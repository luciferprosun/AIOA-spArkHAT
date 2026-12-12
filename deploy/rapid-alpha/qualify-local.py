#!/usr/bin/env python3
"""Assemble and smoke a closed Alpha image from the pinned local Work base."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile


_BASE = "sha256:7d9f42644276fcd3335d979d0fc838371a5c4510028ddc0bccbd5acd93b44096"
_WORK_SHA = "a666cace751febe208add6ea858e452e41f844bd"
_WORK_TREE = "4a41db47eb70646c613cfc5630f559c5b8009301"
_DESTINATION = "/opt/aioa"
_OVERLAY = _DESTINATION + "/alpha-source"
_SMOKE = ["/usr/local/bin/python", "-B", _OVERLAY + "/deploy/rapid-alpha/smoke-local.py"]
_SOURCE_PATHS = (
    "LICENSE", "README.md", "pyproject.toml", "runtime", "web", "lab", "tui",
    "tests/requirements-crypto-linux.txt", "tests/test_read_agent.py", "tests/test_rapid_alpha_web.py",
    "deploy/rapid-alpha/smoke-local.py",
)
_INHERITED_ENV = {
    "PATH", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256", "PYTHONDONTWRITEBYTECODE",
    "PYTHONNOUSERSITE", "PYTHONUNBUFFERED", "PIP_DISABLE_PIP_VERSION_CHECK", "PIP_NO_CACHE_DIR", "AOIA_HOME",
}
_IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
_GIT_ID = re.compile(r"[a-f0-9]{40}")
_OCI_INDEX = "application/vnd.oci.image.index.v1+json"
_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
_OCI_LAYER = "application/vnd.oci.image.layer.v1.tar"
_PLATFORM = {"architecture": "amd64", "os": "linux"}
_ENV = {
    "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1",
}


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _run(arguments, *, timeout=10, stdout=subprocess.PIPE, stdin=None, input_bytes=None):
    return subprocess.run(arguments, env=_ENV, stdin=stdin, input=input_bytes, stdout=stdout, stderr=subprocess.PIPE,
                          check=True, timeout=timeout).stdout


def _checkout(repository, sha, tree):
    _require(_GIT_ID.fullmatch(sha) and _GIT_ID.fullmatch(tree), "INVALID_FREEZE_ID")
    git = ["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repository)]
    data = _run(git + ["rev-parse", "--show-toplevel", "HEAD", "HEAD^{tree}"]).decode().splitlines()
    _require(data == [str(repository), sha, tree], "FREEZE_SOURCE_MISMATCH")
    _require(not _run(git + ["status", "--porcelain", "--untracked-files=normal"]), "FREEZE_CHECKOUT_DIRTY")
    recipe = "deploy/rapid-alpha/qualify-local.py"
    _require(_run(git + ["show", f"{sha}:{recipe}"]) == Path(__file__).read_bytes(), "LOCAL_RECIPE_SOURCE_MISMATCH")
    for path in ("pyproject.toml", "tests/requirements-crypto-linux.txt"):
        _require(_run(git + ["show", f"{sha}:{path}"]) == _run(git + ["show", f"{_WORK_SHA}:{path}"]),
                 "CACHED_DEPENDENCY_CLOSURE_DRIFT")
    return git


def _docker():
    socket = Path("/run/user") / str(os.getuid()) / "docker.sock"
    info = socket.lstat()
    _require(os.getuid() != 0 and stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
             and socket.resolve() == socket, "PRIVATE_ROOTLESS_DOCKER_REQUIRED")
    command = ["/usr/bin/docker", "--host", "unix://" + str(socket)]
    security = json.loads(_run(command + ["info", "--format", "{{json .SecurityOptions}}"]))
    _require("name=rootless" in security, "ROOTLESS_DOCKER_REQUIRED")
    return command


def _inspect(docker, kind, value):
    records = json.loads(_run(docker + [kind, "inspect", value]))
    _require(type(records) is list and len(records) == 1, "DOCKER_INSPECTION_INVALID")
    return records[0]


def _image_policy(image, image_id, *, env):
    config = image["Config"]
    _require(image["Id"] == image_id and image["Os"] == "linux" and image["Architecture"] == "amd64"
             and config["User"] == "10001:10001" and config["WorkingDir"] == _DESTINATION
             and config["StopSignal"] == "SIGINT" and not config.get("ExposedPorts")
             and not config.get("Volumes") and not config.get("Entrypoint")
             and {entry.partition("=")[0] for entry in config["Env"]} == env,
             "LOCAL_IMAGE_POLICY_MISMATCH")


def _base_image(docker):
    try:
        base = _inspect(docker, "image", _BASE)
    except subprocess.CalledProcessError:
        raise ValueError("CACHED_WORK_BASE_REQUIRED") from None
    _image_policy(base, _BASE, env=_INHERITED_ENV)
    labels = base["Config"]["Labels"]
    _require(labels["org.opencontainers.image.revision"] == _WORK_SHA
             and labels["eu.sparkhat.source-tree"] == _WORK_TREE, "WORK_BASE_SOURCE_MISMATCH")
    return base


def _source_archive(git, sha, tree, out):
    archive_path = out / "alpha-source.tar"
    with archive_path.open("xb") as stream:
        _run(git + ["archive", "--format=tar", "--prefix=alpha-source/", sha, *_SOURCE_PATHS],
             stdout=stream, timeout=25)
    with archive_path.open("rb") as stream:
        archive_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    files = {}
    with tarfile.open(archive_path, "r:") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            _require(path.parts and path.parts[0] == "alpha-source" and ".." not in path.parts
                     and (member.isdir() or member.isfile()), "UNSAFE_SOURCE_ARCHIVE")
            if member.isfile():
                relative = path.relative_to("alpha-source").as_posix()
                _require(relative not in files and relative != "alpha-source-files.json", "DUPLICATE_SOURCE_ARCHIVE")
                with archive.extractfile(member) as stream:
                    files[relative] = hashlib.file_digest(stream, "sha256").hexdigest()
    _require("deploy/rapid-alpha/smoke-local.py" in files and "runtime/webapp.py" in files, "SOURCE_OVERLAY_INCOMPLETE")
    manifest = out / "alpha-source-files.json"
    content = json.dumps({
        "commit": sha, "tree": tree, "source_archive_sha256": archive_sha, "file_sha256": files,
    }, sort_keys=True, separators=(",", ":")).encode()
    manifest.write_bytes(content)
    return archive_path, manifest, archive_sha, hashlib.sha256(content).hexdigest(), len(files)


def _create(docker, image, options):
    container = _run(docker + ["container", "create", "--pull=never", "--network=none", *options, image])
    container = container.decode().strip()
    _require(re.fullmatch(r"[a-f0-9]{64}", container), "INVALID_LOCAL_CONTAINER_ID")
    return container


def _remove(docker, container):
    subprocess.run(docker + ["container", "rm", "--force", container], env=_ENV,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True)


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _descriptor(media_type, content):
    return {"mediaType": media_type, "size": len(content), "digest": "sha256:" + hashlib.sha256(content).hexdigest()}


def _blob_name(descriptor):
    digest = descriptor["digest"]
    _require(_IMAGE_ID.fullmatch(digest), "INVALID_OCI_DIGEST")
    return "blobs/" + digest.replace(":", "/")


def _checked_member(archive, descriptor):
    member = archive.getmember(_blob_name(descriptor))
    _require(member.isfile() and member.size == descriptor["size"], "OCI_BLOB_SIZE_MISMATCH")
    with archive.extractfile(member) as stream:
        actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    _require(actual == descriptor["digest"], "OCI_BLOB_HASH_MISMATCH")
    return member


def _read_blob(archive, descriptor, media_type):
    _require(descriptor["mediaType"] == media_type and 0 < descriptor["size"] < 1024 * 1024,
             "INVALID_OCI_DOCUMENT")
    with archive.extractfile(_checked_member(archive, descriptor)) as stream:
        return json.load(stream)


def _add_tar_file(archive, name, size, stream, mode=0o444):
    entry = tarfile.TarInfo(name)
    entry.mode, entry.size = mode, size
    archive.addfile(entry, stream)


def _layer(archive, source_manifest, output):
    with tarfile.open(archive, "r:") as source, tarfile.open(output, "w", format=tarfile.PAX_FORMAT) as layer:
        for member in source:
            name = _DESTINATION.lstrip("/") + "/" + member.name
            if member.isdir():
                entry = tarfile.TarInfo(name)
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                layer.addfile(entry)
            else:
                with source.extractfile(member) as stream:
                    _add_tar_file(layer, name, member.size, stream, 0o555 if member.mode & 0o111 else 0o444)
        data = source_manifest.read_bytes()
        _add_tar_file(layer, _OVERLAY.lstrip("/") + "/alpha-source-files.json", len(data), io.BytesIO(data))
    with output.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"mediaType": _OCI_LAYER, "size": output.stat().st_size, "digest": "sha256:" + digest}


def _export_oci(base_export, base_layers, layer, overlay, labels, env, target):
    with tarfile.open(base_export, "r:") as source, tarfile.open(target, "w", format=tarfile.USTAR_FORMAT) as out:
        with source.extractfile("index.json") as index:
            exported, = json.load(index)["manifests"]
        _require(exported["digest"] == _BASE, "WORK_BASE_EXPORT_MISMATCH")
        root = _read_blob(source, exported, _OCI_INDEX)
        selected, = (item for item in root["manifests"] if item.get("platform") == _PLATFORM)
        manifest = _read_blob(source, selected, _OCI_MANIFEST)
        config = _read_blob(source, manifest["config"], _OCI_CONFIG)
        _require(config["rootfs"]["diff_ids"] == base_layers and len(manifest["layers"]) == len(base_layers),
                 "WORK_BASE_LAYER_MISMATCH")
        config["rootfs"]["diff_ids"].append(overlay["digest"])
        config["history"].append({"created_by": "AIOA exact Git source overlay"})
        settings = config["config"]
        settings["Labels"].update(labels)
        settings["Env"].extend(key + "=" + value for key, value in env.items())
        settings["Cmd"] = _SMOKE
        config_bytes = _json_bytes(config)
        config_ref = _descriptor(_OCI_CONFIG, config_bytes)
        layers = manifest["layers"]
        manifest_bytes = _json_bytes({"schemaVersion": 2, "mediaType": _OCI_MANIFEST, "config": config_ref,
                                      "layers": [*layers, overlay]})
        manifest_ref = _descriptor(_OCI_MANIFEST, manifest_bytes)
        index_bytes = _json_bytes({"schemaVersion": 2, "mediaType": _OCI_INDEX,
                                   "manifests": [{**manifest_ref, "platform": _PLATFORM}]})
        for name, content in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", index_bytes),
                              (_blob_name(config_ref), config_bytes), (_blob_name(manifest_ref), manifest_bytes)):
            _add_tar_file(out, name, len(content), io.BytesIO(content))
        for descriptor in layers:
            _require(descriptor["mediaType"] in {_OCI_LAYER, _OCI_LAYER + "+gzip"}, "UNSUPPORTED_OCI_LAYER")
            member = _checked_member(source, descriptor)
            with source.extractfile(member) as stream:
                _add_tar_file(out, member.name, member.size, stream)
        with layer.open("rb") as stream:
            _add_tar_file(out, _blob_name(overlay), overlay["size"], stream)
    with target.open("rb") as stream:
        return manifest_ref["digest"], hashlib.file_digest(stream, "sha256").hexdigest()


def _assemble(docker, base, archive, manifest, sha, tree, archive_sha, manifest_sha, out):
    labels = {
        "org.opencontainers.image.revision": sha, "eu.sparkhat.source-tree": tree,
        "eu.sparkhat.context-digest": "sha256:" + archive_sha,
        "eu.sparkhat.rapid-alpha.local-base": _BASE, "eu.sparkhat.rapid-alpha.scope": "TEST",
    }
    env = {"PYTHONPATH": f"{_OVERLAY}:{_OVERLAY}/runtime:{_OVERLAY}/tests",
           "AIOA_ALPHA_SOURCE_MANIFEST_SHA256": manifest_sha}
    layers = base["RootFS"]["Layers"]
    target = out / "aioa-alpha-test.oci.tar"
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        exported = Path(scratch) / "base.oci.tar"
        layer = Path(scratch) / "overlay.tar"
        replica_layer = Path(scratch) / "rebuild-overlay.tar"
        _run(docker + ["image", "save", "--output", str(exported), _BASE], timeout=90)
        overlay = _layer(archive, manifest, layer)
        image_id, sha256 = _export_oci(exported, layers, layer, overlay, labels, env, target)
        replica = _layer(archive, manifest, replica_layer)
        _require(replica == overlay and
                 _export_oci(exported, layers, replica_layer, replica, labels, env,
                             Path(scratch) / "rebuild.oci.tar") == (image_id, sha256), "OCI_REBUILD_MISMATCH")
    _run(docker + ["image", "load", "--input", str(target)], timeout=90)
    image = _inspect(docker, "image", image_id)
    _image_policy(image, image_id, env=_INHERITED_ENV | env.keys())
    _require(image["RootFS"]["Layers"] == [*layers, overlay["digest"]] and image["Config"]["Cmd"] == _SMOKE
             and all(image["Config"]["Labels"].get(key) == value for key, value in labels.items())
             and all(key + "=" + value in image["Config"]["Env"] for key, value in env.items()),
             "BUILT_IMAGE_SOURCE_BINDING_MISMATCH")
    return image_id, sha256, overlay["digest"]


def _smoke(docker, image_id):
    container = _create(docker, image_id, [
        "--read-only", "--security-opt=no-new-privileges", "--cap-drop=ALL", "--init",
        "--user=10001:10001", "--memory=512m", "--pids-limit=64",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
        "--tmpfs=/opt/aioa/state:rw,noexec,nosuid,nodev,size=32m,uid=10001,gid=10001,mode=0700",
    ])
    try:
        info = _inspect(docker, "container", container)
        host = info["HostConfig"]
        _require(info["Image"] == image_id and info["ImageManifestDescriptor"]["digest"] == image_id
                 and [info["Path"], *info["Args"]] == _SMOKE
                 and host["ReadonlyRootfs"] is True and host["NetworkMode"] == "none"
                 and not host.get("PortBindings") and not host.get("PublishAllPorts")
                 and not host.get("Binds") and host.get("Privileged") is False
                 and not host.get("Devices") and not host.get("DeviceRequests")
                 and host["CapDrop"] == ["ALL"] and host["Init"] is True
                 and host["Memory"] == 512 * 1024 * 1024 and host["PidsLimit"] == 64
                 and set(host["Tmpfs"]) == {"/tmp", "/opt/aioa/state"},
                 "SMOKE_RUNTIME_POLICY_MISMATCH")
        output = subprocess.run(docker + ["container", "start", "--attach", container], env=_ENV,
                                capture_output=True, timeout=120)
        proof = json.loads(output.stdout)
        terminal = _inspect(docker, "container", container)["State"]
        _require(terminal["Status"] == "exited" and terminal["Running"] is False
                 and terminal["ExitCode"] == output.returncode, "SMOKE_TERMINAL_READBACK_FAILED")
        return proof, output.returncode
    finally:
        _remove(docker, container)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--report", type=Path, help="Fresh absolute output directory for --execute")
    parser.add_argument("--execute", action="store_true", help="Create the local verification image and run smoke")
    args = parser.parse_args(argv)
    evidence = {"schema": "aioa.local-alpha-oci.v2", "authorization": "LOCAL_TEST_ONLY",
                "release": "HELD", "work_base_id": _BASE, "work_source": _WORK_SHA, "work_tree": _WORK_TREE}
    out = None
    try:
        os.umask(0o077)
        repo = args.repository.resolve(strict=True)
        git = _checkout(repo, args.commit, args.tree)
        docker = _docker()
        base = _base_image(docker)
        evidence.update(commit=args.commit, tree=args.tree, state="READY_FOR_LOCAL_ASSEMBLY")
        if args.execute:
            path = args.report
            _require(path is not None and path.is_absolute() and path.parent.resolve() == path.parent
                     and not path.is_relative_to(repo) and not path.exists(), "FRESH_OUTSIDE_REPORT_REQUIRED")
            path.mkdir(mode=0o700)
            out = path
            archive, manifest, archive_sha, manifest_sha, count = _source_archive(git, args.commit, args.tree, out)
            evidence.update(source_archive_sha256=archive_sha, source_manifest_sha256=manifest_sha,
                            source_file_count=count, state="SOURCE_ARCHIVED")
            image_id, oci_sha256, overlay_layer = _assemble(
                docker, base, archive, manifest, args.commit, args.tree, archive_sha, manifest_sha, out,
            )
            evidence.update(local_image_id=image_id, platform_manifest_digest=image_id, oci_tar_sha256=oci_sha256,
                            overlay_layer=overlay_layer, reproducible_rebuild="MATCH", state="LOCAL_IMAGE_ASSEMBLED")
            proof, code = _smoke(docker, image_id)
            if proof.get("smoke") == "BLOCKED" and code == 2:
                # The frozen in-image smoke emits an allowlisted failure code.
                evidence.update(state="BLOCKED", smoke=proof)
            else:
                _require(code == 0 and proof.get("smoke") == "PASS" and proof.get("mode") == "TEST"
                         and proof.get("live_calls") == 0 and proof.get("source_files_checked") == count
                         and proof.get("commit") == args.commit and proof.get("tree") == args.tree
                         and proof.get("source_archive_sha256") == archive_sha
                         and proof.get("source_manifest_sha256") == manifest_sha, "SOURCE_SMOKE_PROOF_MISMATCH")
                evidence.update(state="OFFLINE_QUALIFIED", smoke=proof)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        code = str(error) if re.fullmatch(r"[A-Z_]{1,80}", str(error)) else "LOCAL_ASSEMBLY_OR_SMOKE_FAILED"
        evidence.update(state="BLOCKED", code=code)
    result = json.dumps(evidence, sort_keys=True) + "\n"
    if out is not None:
        (out / "local-alpha-oci.json").write_text(result)
    print(result, end="")
    return 2 if evidence["state"] == "BLOCKED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
