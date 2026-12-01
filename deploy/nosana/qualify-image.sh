#!/usr/bin/env bash
set -euo pipefail
umask 077
export GIT_OPTIONAL_LOCKS=0
cd -- "$(git rev-parse --show-toplevel)"
output="$(realpath -m -- "${1:?pass an external evidence directory}")"
case "$output/" in
    "$PWD/"*) printf '%s\n' 'Use an evidence directory outside the source checkout.' >&2; exit 2 ;;
esac
test ! -e "$output"
test -z "$(git status --porcelain)"
mkdir -m 0700 -- "$output"
source_sha=$(git rev-parse HEAD)
source_tree=$(git rev-parse 'HEAD^{tree}')
context=$(mktemp -d)
builder=""
container=""
cleanup() {
    if [ -n "$container" ]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
    if [ -n "$builder" ]; then docker buildx rm "$builder" >/dev/null 2>&1 || true; fi
    rm -rf -- "$context"
}
trap cleanup EXIT
git archive "$source_sha" LICENSE README.md pyproject.toml runtime web lab tui \
    deploy/nosana/Dockerfile deploy/nosana/build-requirements.lock \
    deploy/nosana/qualification-profile.json tests/requirements-crypto-linux.txt | tar -xf - -C "$context"
if [ -n "${GITHUB_ACTIONS:-}" ]; then
    builder="aioa-nosana-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
    docker buildx create --name "$builder" --driver docker-container \
        --driver-opt image=moby/buildkit@sha256:b059f8d7226d0b326bc871af489a5dddf65e36af4d20d14251b072974d9ee87c >/dev/null
fi
buildx=(docker buildx build)
if [ -n "$builder" ]; then buildx+=(--builder "$builder"); fi
args=(--platform linux/amd64 --file "$context/deploy/nosana/Dockerfile"
    --tag "aioa-nosana-qualification:$source_sha"
    --label "org.opencontainers.image.revision=$source_sha"
    --label "eu.sparkhat.source-tree=$source_tree")
"${buildx[@]}" "${args[@]}" --provenance=mode=max \
    --attest 'type=sbom,generator=docker/buildkit-syft-scanner@sha256:873a7458c3c8ac8e32c7b796c10e1600b07b963d2aa000a72a2d97aaaa2d6315' \
    --metadata-file "$output/build-metadata.json" \
    --output "type=oci,dest=$output/aioa-qualification.oci.tar" "$context"
# Import the exact OCI bytes for the runtime smoke. The Docker exporter may
# discard attestations, so verify and retain them in the original OCI archive.
docker load -i "$output/aioa-qualification.oci.tar"
container_image="aioa-nosana-qualification:$source_sha"
image_revision=$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$container_image")
test "$image_revision" = "$source_sha"
container=$(docker run --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /opt/aioa/state:uid=10001,gid=10001,mode=0700 \
    --tmpfs /tmp:uid=10001,gid=10001,mode=0700 -d "$container_image")
for attempt in $(seq 1 30); do
    if docker exec -i "$container" python - >/dev/null 2>&1 <<'PYTHON'
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

base = 'http://127.0.0.1:4317'
with urlopen(base + '/api/bounded/status', timeout=2) as response:
    status = json.load(response)
    assert response.status == 200 and status['core'] == 'BOUND_OFFLINE_FIXTURE'
    assert status['effect_authority'] == 'NONE' and status['live_verified'] is False
try:
    with urlopen(Request(base + '/api/chat', data=b'{}', method='POST'), timeout=2):
        raise SystemExit('Chat route unexpectedly enabled')
except HTTPError as error:
    assert error.code == 403
PYTHON
    then
        printf '%s\n' 'Bounded offline Core endpoint passed with network none.'
        break
    fi
    if [ "$attempt" = 30 ]; then docker logs "$container"; exit 1; fi
    sleep 1
done
python3 deploy/nosana/release-evidence.py "$output" "$source_sha" "$source_tree"
