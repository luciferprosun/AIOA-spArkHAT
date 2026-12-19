"""Read-only public material for the existing LIVE44 image. Never generates keys or installs."""
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and os.getuid() != 0):
        raise SystemExit("HELD_UNPRIVILEGED_ISOLATED_REQUIRED")
    root = HERE.parents[1]
    if HERE.name != "host_authority" or HERE.parent.name != "deploy":
        raise SystemExit("HELD_RUN_FROM_REVIEWED_SOURCE_ONLY")
    sys.path[:0] = [str(HERE/"live44"),str(root),str(root/"runtime")]

import live44_custody as roles
import live44_registry as registry
import release_target as image
from runtime.host_authority_platform import PlatformHeld, linux
from runtime.host_authority_platform.authentication import LIBCRYPTO
from runtime.host_authority_platform.supervisor import _root_bytes, _root_json, _stamp
from runtime.host_authority_platform.wire import (
    canonical_bytes, digest, fields, reject_number, require as check, unique_object, MAX_PACKET_BYTES)
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf, _h2_host as h, _h2_authority as a
from runtime.browser_agent.sparkhat_browser._h2_launch import _component_seal
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _signed

enrollment = roles.reg
FORMAT = "aioa.live44.public-input.v1"


def decode_pub(raw):
    # Only existing public SPKI or OpenSSH Ed25519 exports. A bare 32-byte seed is not an import format.
    check(b'PRIVATE KEY' not in raw and 0<len(raw)<=2048,"PUBLIC_KEY_REQUIRED")
    if '/usr/lib/python3/dist-packages' not in sys.path:
        sys.path.append('/usr/lib/python3/dist-packages')
    from cryptography.hazmat.primitives import serialization as codec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    raw=raw.strip()
    if raw.startswith(b'ssh-ed25519 '):
        check(len(raw.splitlines())==1,"MULTIPLE_KEYS")
        key=codec.load_ssh_public_key(raw)
    else:
        check(raw.startswith(b'-----BEGIN PUBLIC KEY-----') and raw.endswith(b'-----END PUBLIC KEY-----')
              and raw.count(b'-----BEGIN')==raw.count(b'-----END')==1,"PUBLIC_SPKI_REQUIRED")
        key=codec.load_pem_public_key(raw)
    check(isinstance(key,Ed25519PublicKey),"ED25519_PUBLIC_KEY_REQUIRED")
    return key.public_bytes(codec.Encoding.Raw,codec.PublicFormat.Raw).hex()


def read(directory, name, limit=1<<20):
    check(Path(name).name == name and name not in ("",".",".."),"PUBLIC_FILENAME")
    path = directory/name
    check(path.resolve(strict=True)==path, "PUBLIC_PATH")
    fd = os.open(path,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and not info.st_mode & 0o022
              and info.st_uid in (0,os.getuid()) and 0 < info.st_size <= limit, "PUBLIC_SOURCE")
        data = os.pread(fd,limit+1,0)
        check(len(data)==info.st_size and _stamp(info)==_stamp(os.fstat(fd))==_stamp(path.lstat()),
              "PUBLIC_READBACK")
        return data
    finally:
        os.close(fd)


def parse(data):
    row = json.loads(data.decode("ascii"),object_pairs_hook=unique_object,
                     parse_float=reject_number,parse_constant=reject_number)
    check(type(row) is dict,"PUBLIC_FIELDS")
    return row


def measured(source, release, directory):
    """The assessor signs the measurement only after the actual publication and CI readback."""
    def git(*args):
        return subprocess.check_output(("/usr/bin/git","--no-optional-locks","-C",str(source),
                   "-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null",*args),stdin=subprocess.DEVNULL,
                   env={"PATH":"/usr/bin:/bin","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
                        "GIT_NO_REPLACE_OBJECTS":"1","GIT_TERMINAL_PROMPT":"0"},timeout=30).decode("ascii").strip()
    check(git("symbolic-ref","--short","HEAD")==h._PR_BRANCH and
          git("show","-s","--no-show-signature","--format=%H %T %P","HEAD").split()==
          [release.head,release.tree,image.PARENT] and
          not git("status","--porcelain","--untracked-files=normal"), "REGISTRATION_GIT_BINDING")
    image.check_ci(SimpleNamespace(publication=directory/"github-readback.json",ci=directory/"ci-final.json",
                                   manifest=directory/"MANIFEST.sha256"),release)
    path = source/"deploy/host_authority/live44"
    hashes = {f+".py":sha256(read(path,f+".py")).hexdigest() for f in image.FILES}
    check(len(hashes)==len(image.FILES) and set(roles.MODULES)<=hashes.keys(), "REGISTRATION_IMAGE")
    return _component_seal(source),digest(hashes),{k:hashes[k] for k in roles.MODULES}


def subjects(data, pubs, operator, root_key, root_pin, extra, boot, measurement, now):
    """Build only public documents. Neither signature can be provided by the other role."""
    fields(data,("schema","release","identity","provider","h1_roles","roles","accounts","members",
                 "generation","previous_sha256","issued_at","expires_at","revoked"))
    check(data["schema"]==FORMAT, "PUBLIC_VERSION")
    release = h._Release(**data["release"])
    component,host_image,files = measurement
    registry.key_check(root_key,root_pin)
    bound = dict(head=release.head,tree=release.tree,component_sha256=component,
                 host_image_sha256=host_image,h1_subject_sha256=digest(xf.subject(release,component)))
    control = dict(release=bound,provider=data["provider"],h1_roles=data["h1_roles"],
                   roles=data["roles"],identity_sha256=digest(data["identity"]))
    projected = enrollment.project(pubs,data["identity"],operator,control,bound)
    record,trust = (parse(projected[k]) for k in enrollment.NATIVE)
    profile = roles.roster(record,trust,control,data["accounts"],bound,files,sha256(boot.encode("ascii")).hexdigest())
    target = registry.binding(record,trust,profile,image.PARENT)
    members = []
    for row,pub in zip(data["members"],extra,strict=True):
        fields(row,("identity_sha256","role","fingerprint","scopes"))
        members.append(dict(row,public_key=pub))
    body = dict(schema=registry.REGISTRY,issuer_role="OWNER",owner_key_sha256=root_pin,binding=target,
                members=members,**{k:data[k] for k in ("generation","previous_sha256","issued_at",
                                                       "expires_at","revoked")})
    registry.validate(body,target,root_pin,now)
    check(len(canonical_bytes(dict(body=body,signature="0"*128)))<=MAX_PACKET_BYTES, "REGISTRY_SIZE")
    assessor = image.subject(release,component,host_image,digest(record))
    return record,trust,profile,body,assessor


def verified(documents, owner, root_key, assessor, now, prior=None):
    record,trust,profile,body,expected = documents
    verifier = a.SignatureVerifier(record)
    registry.same(owner["body"],body,"PUBLIC_REGISTRY_DRIFT")
    pin = dict(public_key=root_key,fingerprint=body["owner_key_sha256"],generation=body["generation"],
               owner_sha256=record["owner_sha256"],host_sha256=record["host_sha256"],registry_sha256=digest(owner))
    registry.verify_registry(verifier,pin,owner,record,trust,profile,image.PARENT,now)
    if prior is None:
        check(body["generation"]==1, "REGISTRY_PREDECESSOR_REQUIRED")
    else:
        old_pin,old = prior
        check(registry.transition(verifier,old_pin,old,owner,record,trust,profile,image.PARENT,now)
              ==pin["registry_sha256"],"REGISTRY_TRANSITION")
    actual,_ = _signed(verifier,record["assessor_public_key"],image.DOMAIN,canonical_bytes(assessor))
    registry.same(actual,expected,"PUBLIC_ASSESSOR_DRIFT")
    return dict(zip((*enrollment.NATIVE,"live44-roles.json","live44-owner.json","live44-authority.json",
                     "h2-release.json"), (record,trust,profile,pin,owner,assessor),strict=True))


def capture(directory, root_pin, mode):
    registry._quiet()
    for name in registry.STOP:
        h._absent(directory/name)
    info = directory.lstat()
    check(directory.resolve(strict=True)==directory and stat.S_ISDIR(info.st_mode)
          and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700, "PUBLIC_DIRECTORY")
    data = parse(read(directory,"registration.json"))
    check(type(data["members"]) is list and len(data["members"])<=64,"PUBLIC_MEMBERS")
    exports = {k:decode_pub(read(directory,k+".pub",2048)) for k in enrollment.ROLES}
    root_key = decode_pub(read(directory,"owner.pub",2048))
    extra = [decode_pub(read(directory,f"member-{i}.pub",2048)) for i in range(len(data["members"]))]
    operator = dict(operator_uid=os.getuid(),operator_gid=os.getgid(),
                    libcrypto_sha256=sha256(_root_bytes(LIBCRYPTO,32*1024*1024)).hexdigest())
    bound = measured(HERE.parents[1],h._Release(**data["release"]),directory)
    now = time.time_ns()//10**9
    documents = subjects(data,exports,operator,root_key,root_pin,extra,linux.boot_id(),bound,now)
    record,trust,profile,body,assessor = documents
    if mode=="prepare":
        return {"owner.message":[registry.REGISTRY,body],"assessor.message":[image.DOMAIN,assessor],
                enrollment.NATIVE[0]:record,enrollment.NATIVE[1]:trust,"live44-roles.json":profile}
    prior = None
    if body["generation"]==1:
        for path in (registry.ANCHOR,registry.PUBLIC):
            h._absent(path)
    else:
        prior = (_root_json(registry.ANCHOR),_root_json(registry.PUBLIC))
    return verified(documents,parse(read(directory,"owner.signed.json")),root_key,
                    parse(read(directory,"assessor.signed.json")),now,prior)


def main(args):
    check(len(args) in (3,4) and args[0] in ("prepare","verify"),"USE_MODE_DIRECTORY_OWNER_RAW_SHA256")
    mode,path,pin = args[:3]
    inputs = (Path(path),pin,mode)
    results = capture(*inputs)
    registry.same(results,capture(*inputs),"REGISTRATION_DRIFT")
    registry._quiet()
    if len(args)==4:
        check(args[3] in results,"PUBLIC_FILE_UNKNOWN")
        sys.stdout.buffer.write(canonical_bytes(results[args[3]]))
    else:
        print(json.dumps(dict(state="PUBLIC_MATERIAL_ONLY",mode=mode,installed=False,live=False,
                              authorized=False,sha256={k:digest(v) for k,v in results.items()}),sort_keys=True))


if __name__=="__main__":
    try:
        main(sys.argv[1:])
    except Exception as exc:
        reason = str(exc) if type(exc) is PlatformHeld else type(exc).__name__
        print(json.dumps(dict(state="HELD",reason=reason,authorized=False)),file=sys.stderr)
        raise SystemExit(78) from None
