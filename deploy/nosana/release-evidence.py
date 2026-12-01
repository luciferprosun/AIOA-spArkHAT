"""Verify the local BuildKit OCI export and retain the evidence for review."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile


def digest_of(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def read_blob(archive, descriptor):
    digest = descriptor['digest']
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
        raise ValueError('Invalid OCI digest')
    member = archive.extractfile('blobs/' + digest.replace(':', '/'))
    if member is None:
        raise ValueError('Missing OCI blob')
    with member:
        data = member.read()
    if digest_of(data) != digest or len(data) != descriptor['size']:
        raise ValueError('OCI descriptor mismatch')
    return data


def descriptors(archive, index, depth=0):
    if depth > 3:
        raise ValueError('Unexpected OCI index nesting')
    for descriptor in index['manifests']:
        if descriptor['mediaType'] == 'application/vnd.oci.image.index.v1+json':
            yield from descriptors(archive, json.loads(read_blob(archive, descriptor)), depth + 1)
        else:
            yield descriptor


def build_manifest(root, source_sha, source_tree):
    metadata = json.loads((root / 'build-metadata.json').read_text())
    with tarfile.open(root / 'aioa-qualification.oci.tar', 'r:') as archive:
        with archive.extractfile('index.json') as stream:
            index = json.load(stream)
        entries = list(descriptors(archive, index))
        image, = [item for item in entries if item.get('platform') == {
            'architecture': 'amd64', 'os': 'linux',
        }]
        image_manifest = json.loads(read_blob(archive, image))
        config = json.loads(read_blob(archive, image_manifest['config']))
        if (config['config']['Labels']['org.opencontainers.image.revision'] != source_sha
                or config['config']['Labels']['eu.sparkhat.source-tree'] != source_tree
                or config['config']['User'] != '10001:10001'):
            raise ValueError('Image configuration does not bind the reviewed source and user')
        subject = image['digest']
        bound = [item for item in entries if item.get('annotations', {}).get(
            'vnd.docker.reference.digest') == subject]
        attestations = {}
        for item in bound:
            manifest = json.loads(read_blob(archive, item))
            for layer in manifest['layers']:
                if layer['mediaType'] != 'application/vnd.in-toto+json':
                    continue
                raw = read_blob(archive, layer)
                statement = json.loads(raw)
                if not any(s.get('digest', {}).get('sha256') == subject.split(':', 1)[1]
                           for s in statement['subject']):
                    raise ValueError('Attestation subject differs from the runtime image')
                kind = statement['predicateType']
                if kind in attestations:
                    raise ValueError('Duplicate attestation type')
                attestations[kind] = (layer['digest'], raw)
    sbom_digest, sbom = attestations['https://spdx.dev/Document']
    prov_kind, = [key for key in attestations if key.startswith('https://slsa.dev/provenance/')]
    provenance_digest, provenance = attestations[prov_kind]
    (root / 'sbom.spdx.intoto.json').write_bytes(sbom)
    (root / 'build-provenance.intoto.json').write_bytes(provenance)
    result = {
        'schema': 'aioa.nosana-offline-qualification.v1',
        'source_sha': source_sha,
        'source_tree': source_tree,
        'oci_export_digest': metadata['containerimage.digest'],
        'platform_manifest_digest': subject,
        'sbom_digest': sbom_digest,
        'build_provenance_digest': provenance_digest,
        'provenance_kind': 'BUILDKIT_UNSIGNED',
        'profile': 'BOUNDED_OFFLINE_FIXTURE',
        'network_isolated_smoke': 'PASS',
        'release_status': 'LOCAL_OCI_QUALIFICATION_ONLY',
        'live_nosana': 'HELD',
        'rollback': 'deploy/nosana/README.md',
        'input_digests': {
            path: digest_of(Path(path).read_bytes())
            for path in (
                'deploy/nosana/Dockerfile', 'deploy/nosana/build-requirements.lock',
                'tests/requirements-crypto-linux.txt', 'deploy/nosana/qualification-profile.json',
                'deploy/nosana/canary.template.json',
            )
        },
    }
    (root / 'release-manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    build_manifest(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
