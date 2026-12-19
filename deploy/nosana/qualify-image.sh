#!/usr/bin/env bash
set -euo pipefail
umask 077
export GIT_OPTIONAL_LOCKS=0
cd -- "$(git rev-parse --show-toplevel)"
output="$(realpath -m -- "${1:?pass an external evidence directory}")"
source_sha="${2:?pass the frozen source SHA}"
source_tree="${3:?pass the frozen Git tree}"
case "$output/" in
    "$PWD/"*) printf '%s\n' 'Use an evidence directory outside the source checkout.' >&2; exit 2 ;;
esac
[[ "$source_sha" =~ ^[0-9a-f]{40}$ && "$source_tree" =~ ^[0-9a-f]{40}$ ]]
test "$(git rev-parse HEAD)" = "$source_sha"
test "$(git rev-parse "$source_sha^{tree}")" = "$source_tree"
test ! -e "$output"
test -z "$(git status --porcelain)"
mkdir -m 0700 -- "$output"
scratch=$(mktemp -d)
builder=""
cleanup() {
    if [ -n "$builder" ]; then docker buildx rm "$builder" >/dev/null 2>&1 || true; fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
context="$scratch/context"
mkdir "$context"
git archive "$source_sha" LICENSE README.md pyproject.toml runtime web lab tui \
    deploy/nosana tests/requirements-crypto-linux.txt .github/workflows/nosana-qualification.yml \
    > "$scratch/context.tar"
context_digest="sha256:$(sha256sum "$scratch/context.tar" | cut -d' ' -f1)"
tar -xf "$scratch/context.tar" -C "$context"
if [ -n "${GITHUB_ACTIONS:-}" ]; then
    builder="aioa-nosana-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
    docker buildx create --name "$builder" --driver docker-container \
        --driver-opt image=moby/buildkit@sha256:b059f8d7226d0b326bc871af489a5dddf65e36af4d20d14251b072974d9ee87c >/dev/null
fi
buildx=(docker buildx build)
if [ -n "$builder" ]; then buildx+=(--builder "$builder"); fi
"${buildx[@]}" --platform linux/amd64 --file "$context/deploy/nosana/Dockerfile" \
    --tag "aioa-nosana-qualification:$source_sha" \
    --label "org.opencontainers.image.revision=$source_sha" \
    --label "eu.sparkhat.source-tree=$source_tree" \
    --label "eu.sparkhat.context-digest=$context_digest" \
    --provenance=mode=max \
    --attest 'type=sbom,generator=docker/buildkit-syft-scanner@sha256:873a7458c3c8ac8e32c7b796c10e1600b07b963d2aa000a72a2d97aaaa2d6315' \
    --metadata-file "$output/build-metadata.json" \
    --output "type=oci,dest=$output/aioa-qualification.oci.tar" "$context"
frozen="$context/deploy/nosana"
cmp deploy/nosana/qualify-image.sh "$frozen/qualify-image.sh"
python3 "$frozen/release-evidence.py" prepare "$output" "$context" "$source_sha" "$source_tree" "$context_digest"
python3 "$frozen/smoke-image.py" "$output"
python3 "$frozen/release-evidence.py" finalize "$output" "$context" "$source_sha" "$source_tree" "$context_digest"
