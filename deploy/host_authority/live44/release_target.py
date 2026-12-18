"""One immutable post-CI image binding, outside the Git tree it describes."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from runtime.browser_agent.sparkhat_browser import _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _signed,_nonzero
from runtime.host_authority_platform.launch_contract import IMAGE
from runtime.host_authority_platform.supervisor import _root_bytes
from runtime.host_authority_platform.wire import require,digest,canonical_bytes

PARENT="f25e76f9a5bc933adbfd582a2e83a230fea4f4f3"
OLD_TREE="dd53dbc5e0c2f350943c47fc00999591ce6d1cd4"
OLD_COMPONENT="11b1c1454cf177e708f071fb8dc3b5a23cda4e092e85c8e768ac73f829990d19"
DOMAIN="aioa.live44.h2.reviewed-host-image.v1"
FILES=("h1_reservation","h2_completion","h2_pending","h2_recovery","h2_subject","native_collector",
       "native_dispatch","native_flow","native_gio","native_receipts","native_roles","protected_core","protected_pair",
       "protected_supervisor","release_target")


def subject(release,component,host_image,enrollment):
    require(type(release) is h._Release and h._hex(release.head,40) and h._hex(release.tree,40)
            and release.head!=PARENT and release.tree!=OLD_TREE and component!=OLD_COMPONENT
            and _nonzero(component,host_image,enrollment,release.publication_sha256,release.ci_sha256,
                         release.manifest_sha256),"H2_NEW_CI_TARGET_REQUIRED")
    return dict(schema=DOMAIN,parent=PARENT,release=asdict(release),component_sha256=component,
                host_image_sha256=host_image,enrollment_sha256=enrollment,scope="RELEASE_BINDING_ONLY")


def require_target(ex,enrollment):
    """Same readback in the policy predicate, signing flow, supervisor and observer."""
    path=a.ETC/"h2-release.json"
    packet=a._root_json(path)
    require(Path(__file__)==IMAGE/"release_target.py","H2_PROTECTED_IMAGE_REQUIRED")
    files={f+".py":sha256(_root_bytes(IMAGE/(f+".py"),1<<20)).hexdigest() for f in FILES}
    body,_=_signed(a.SignatureVerifier(enrollment),enrollment["assessor_public_key"],DOMAIN,
                   canonical_bytes(packet))
    expected=subject(ex.release,ex.component_sha256,digest(files),digest(enrollment))
    require(canonical_bytes(body)==canonical_bytes(expected) and digest(packet)==digest(a._root_json(path)),
            "H2_IMAGE_CHANGED")
    return digest(packet)


def check_ci(layout,release):
    h._check_release_files(layout,release)
    ci=h._json_row(h._file_bytes(layout.ci,release.ci_sha256))
    require(ci.get("parent")==PARENT,"H2_PUBLICATION_PARENT_DRIFT")
