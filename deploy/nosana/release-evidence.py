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


def file_digest(path):
    with path.open('rb') as stream:
        return 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest()


def prepare(root, context, source_sha, source_tree, context_digest):
    metadata = json.loads((root / 'build-metadata.json').read_text())
    with tarfile.open(root / 'aioa-qualification.oci.tar', 'r:') as archive:
        with archive.extractfile('index.json') as stream:
            index = json.load(stream)
        descriptor, = index['manifests']
        export_digest = descriptor['digest']
        if export_digest != metadata['containerimage.digest']:
            raise ValueError('BuildKit digest differs from the exported OCI index')
        entries = list(descriptors(archive, index))
        image, = [item for item in entries if item.get('platform') == {
            'architecture': 'amd64', 'os': 'linux',
        }]
        image_manifest = json.loads(read_blob(archive, image))
        config = json.loads(read_blob(archive, image_manifest['config']))
        if (config['config']['Labels']['org.opencontainers.image.revision'] != source_sha
                or config['config']['Labels']['eu.sparkhat.source-tree'] != source_tree
                or config['config']['Labels']['eu.sparkhat.context-digest'] != context_digest
                or config['config']['User'] != '10001:10001'
                or config['config']['StopSignal'] != 'SIGINT'
                or config['config'].get('Entrypoint')
                or config['config']['Cmd'] != [
                    'aioa-sparkhat-web', '--bounded-core-offline', '/opt/aioa/qualification-profile.json',
                    '--state-dir', '/opt/aioa/state', '--host', '127.0.0.1', '--port', '4317',
                ]):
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
    identity = {
        'source_sha': source_sha, 'source_tree': source_tree,
        'context_archive_digest': context_digest,
        'oci_export_digest': export_digest, 'platform_manifest_digest': subject,
        'config_digest': image_manifest['config']['digest'],
        'archive_digest': file_digest(root / 'aioa-qualification.oci.tar'),
        'build_metadata_digest': file_digest(root / 'build-metadata.json'),
        'command': config['config']['Cmd'],
        'sbom_digest': sbom_digest, 'build_provenance_digest': provenance_digest,
        'input_digests': {
            path.relative_to(context).as_posix(): file_digest(path)
            for path in sorted(context.rglob('*')) if path.is_file()
        },
    }
    write_json(root / 'oci-identity.json', identity)


def write_json(path, content):
    path.write_text(json.dumps(content, indent=2) + '\n')


def finalize(root, _context, source_sha, source_tree, context_digest):
    identity = json.loads((root / 'oci-identity.json').read_text())
    receipt_path = root / 'smoke-receipt.json'
    receipt = json.loads(receipt_path.read_text())
    if (identity['source_sha'], identity['source_tree'], identity['context_archive_digest']) != (
            source_sha, source_tree, context_digest):
        raise ValueError('OCI identity differs from frozen build-qualification inputs')
    if (receipt['schema'] != 'aioa.nosana-runtime-smoke.v1' or receipt['identity'] != identity
            or receipt['network'] != 'none' or receipt['rootfs_readonly'] is not True
            or receipt['published_ports'] or receipt['ingress_without_core']['unavailable_code'] != 503):
        raise ValueError('Observed isolation receipt missing or mismatched')
    first, restart = receipt['first_boot'], receipt['restart']
    if (first['started_at'] == restart['started_at']
            or first['core']['lease_inode'] != restart['core']['lease_inode']):
        raise ValueError('Persistent lease restart was not observed')
    for boot in (first, restart):
        if (boot['stop']['exit_code'] != 0 or boot['stop']['running'] is not False
                or boot['stop']['oom_killed'] is not False
                or boot['core']['pid1'] != {'Uid': [10001] * 4, 'Gid': [10001] * 4}
                or not boot['core']['core_denials']
                or set(boot['core']['core_denials'].values()) != {403}
                or boot['ingress']['projection']['live_inference'] is not False):
            raise ValueError('Observed runtime qualification is incomplete')
    result = {
        'schema': 'aioa.nosana-offline-qualification.v2',
        **identity,
        'provenance_kind': 'BUILDKIT_UNSIGNED',
        'profile': 'BOUNDED_OFFLINE_FIXTURE',
        'observed_smoke_receipt_digest': file_digest(receipt_path),
        'observed_launcher_log_digest': file_digest(root / 'smoke-log.txt'),
        'qualification_status': 'VERIFIED_OBSERVATIONS',
        'live_nosana': 'HELD',
        'rollback': 'deploy/nosana/README.md',
    }
    write_json(root / 'release-manifest.json', result)
    print(json.dumps({key: result[key] for key in (
        'source_sha', 'source_tree', 'oci_export_digest', 'platform_manifest_digest',
        'sbom_digest', 'build_provenance_digest', 'observed_smoke_receipt_digest',
        'qualification_status',
    )}, indent=2))


if __name__ == '__main__':
    phase, root, context, source_sha, source_tree, context_digest = sys.argv[1:]
    {'prepare': prepare, 'finalize': finalize}[phase](
        Path(root), Path(context), source_sha, source_tree, context_digest,
    )
