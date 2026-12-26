"""One immutable post-CI image binding, outside the Git tree it describes."""
from dataclasses import asdict
from hashlib import sha256
import os
from pathlib import Path

from runtime.browser_agent.sparkhat_browser import _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _signed,_nonzero
from runtime.host_authority_platform.launch_contract import IMAGE
from runtime.host_authority_platform.supervisor import _root_bytes
from runtime.host_authority_platform.wire import require,digest,canonical_bytes

# Pin the immediate Git parent. Never substitute the cumulative review base.
PARENT="cfa0f9025c0e703ef68e829ebbfa283f6f05a4cd"
SUPERSEDED=("f5e1d4abb38fcfb53204d4e056b7363621ccc941",
            "95c6c6e82677ba06b04b9578235a7aae831dec8b",
            "753e07ec32738f8fa352f28a508a96006b1795fb",
            "56f430e89c3dbb22ae8b5267eded28ea2797780b",
            "6197b0a92b894b97f7b774944f960eddddeb9df3",
            "07282443db15755e24b29d6b8cf59b0ed4dc82ee",
            "d8ab829adfa610c5ca169182b132fd28851deaa6",
            "aecb048403ae8156ad5d07b71f8d9e6bcaddc693",
            "9fde1af799a08bfd305820676d49e247b66cc8ca",
            "a6b179848ef1e2cf2504d6eddf7bded278e9008a",
            "d7697424fd4548cff026c08039904dcc01c6d1f0", "ee44d93f603858fabdd343c22527801410e9ab73",
            "ff6148df3a7ec42fe48460c1a94bdd85d2b1887c", "2665482e679624397e02f5ae6662cbef6299f568",
            "ea86c892e61d81c20adeb38d2fa9d977fb8d461d", "a705628a9832978a95fddfe4090ab2b467cba4bb",
            "f25e76f9a5bc933adbfd582a2e83a230fea4f4f3", "9c92f6e3d540da4929119860f27248e8f668f6eb",
            "37930fc1377ddfec1b3144cbdcd9db0f042b9702", "a8ea57afbceaeb0fd9fddc67dddaf910c956faba")
OLD_TREE="dea40c5788813d1261db4edaed22d1ff2ce2fde0"
# Intermediate owner candidates and the previous release cannot qualify as this image.
STAGE_III_TREES=("a051bf2ea43713d232e99cb9917ee43216a95bff",
                 "4af1d5837c67d544f727478f3f7bf1b7a5fb7cb6",
                 "496e4cb72e6ae33c09c412475c677bb196290a83",
                 "b22b78e1a502f6daa2196809f4e3042bf15ddc36",
                 "6ff8a4360b6e24e9e704808411113aa4ceed92b2",
                 "85c3698afc96e94494f5b8ddbc895f0729e61bf9",
                 "d2073faf4858f274c91fceda08e21d0be6a0e8d0",
                 "4e8bbfe893eb97bfc6fca17eda0faf276963f628",
                 "2e5533aeedbe753a43f8d437d7889ef4c3a7943f")
PREVIOUS_PARENT_TREE="22d020ed0dcbd424d4df680cc34d436de552a101"
LAST_PUBLISHED_TREE="befe8807b89e370989f27c360f949823d97bd429"
PREVIOUS_CI_TREE="9b8f07e18e569c774954e38cabead8688a7be8cb"
FAILED_PARENT_TREE="fc0680a6519ae291052cd93ea97601d70de9e546"
PREVIOUS_TREE="9dd82a495db69be17bc9e932a338718a9162309c"
PRIOR_TREE="dd53dbc5e0c2f350943c47fc00999591ce6d1cd4"
STAGE_III_RELEASE_COMPONENT="accd29d541f3a85711dc24e08528917ca3f2ae9a57887f30324d5c95e5d9b2a5"
OLD_COMPONENT="fa7e445abebee8298c3efd1c1df7f47c1dff799ef703095093f330937e0cc420"
PREVIOUS_COMPONENT="041fd2befddece2fee760ab0f9151930cd282a4fcf0cc7104f75fadcf2f8e4f9"
PRIOR_COMPONENT="11b1c1454cf177e708f071fb8dc3b5a23cda4e092e85c8e768ac73f829990d19"
DOMAIN="aioa.live44.h2.reviewed-host-image.v1"
FILES=("h1_reservation","h2_completion","h2_pending","h2_recovery","h2_subject","native_collector",
       "native_dispatch","native_flow","native_gio","native_receipts","native_roles","protected_core","protected_pair",
       "protected_supervisor","release_target","operator_channels","role_handoff","role_transfer",
       "cross_uid","role_manager","live44_manager","p2_supervisor","live44_observation",
       "live44_enrollment","live44_custody","live44_review","native_platform",
       "live44_prompt","live44_registry","live44_decisions")


def subject(release,component,host_image,enrollment):
    require(type(release) is h._Release and h._hex(release.head,40) and h._hex(release.tree,40)
            and release.head not in (PARENT, *SUPERSEDED)
            and release.tree not in (OLD_TREE, *STAGE_III_TREES, PREVIOUS_PARENT_TREE, LAST_PUBLISHED_TREE,
                                     PREVIOUS_CI_TREE, FAILED_PARENT_TREE, PREVIOUS_TREE, PRIOR_TREE)
            and component not in (STAGE_III_RELEASE_COMPONENT, OLD_COMPONENT, PREVIOUS_COMPONENT, PRIOR_COMPONENT)
            and _nonzero(component,host_image,enrollment,release.publication_sha256,release.ci_sha256,
                         release.manifest_sha256),"H2_NEW_CI_TARGET_REQUIRED")
    return dict(schema=DOMAIN,parent=PARENT,release=asdict(release),component_sha256=component,
                host_image_sha256=host_image,enrollment_sha256=enrollment,scope="RELEASE_BINDING_ONLY")


def _read_bound_release(enrollment):
    require(Path(__file__)==IMAGE/"release_target.py" and os.statvfs(IMAGE).f_flag & os.ST_RDONLY
            and not os.path.lexists(IMAGE/".git"),"H2_PROTECTED_IMAGE_REQUIRED")
    a._check_enrollment(enrollment)
    path=a.ETC/"h2-release.json"
    packet=a._root_json(path)
    body,_=_signed(a.SignatureVerifier(enrollment),enrollment["assessor_public_key"],DOMAIN,
                   canonical_bytes(packet))
    require(digest(packet)==digest(a._root_json(path)), "H2_IMAGE_CHANGED")
    return packet,body


def _host_digest():
    return digest({f+".py":sha256(_root_bytes(IMAGE/(f+".py"),1<<20)).hexdigest() for f in FILES})


def protected_source(digests):
    """Resolve the installed Core to its externally attested Git release, with no Git checkout."""
    from runtime.browser_agent.sparkhat_browser._h2_launch import _component_seal

    enrollment=a._root_json(a._ENROLL)
    _,body=_read_bound_release(enrollment)
    release=h._Release(**body["release"])
    expected=subject(release,_component_seal(IMAGE),_host_digest(),digest(enrollment))
    source=a._root_json(a.ETC/"source-snapshot.json")
    image=a._root_json(a.ETC/"source-files.json")
    require(canonical_bytes(body)==canonical_bytes(expected)
            and (release.head,release.tree)==(source["source_head"],source["source_tree"])
            and digest(image)==source["source_sha256"]
            and all(image.get(name)==value for name,value in digests.items())
            and digest(enrollment)==digest(a._root_json(a._ENROLL)), "H2_IMAGE_CHANGED")
    return release.head


def require_target(ex,enrollment):
    """Same readback in the policy predicate, signing flow, supervisor and observer."""
    packet,body=_read_bound_release(enrollment)
    expected=subject(ex.release,ex.component_sha256,_host_digest(),digest(enrollment))
    require(canonical_bytes(body)==canonical_bytes(expected),"H2_IMAGE_CHANGED")
    return digest(packet)


def check_ci(layout,release):
    h._check_release_files(layout,release)
    ci=h._json_row(h._file_bytes(layout.ci,release.ci_sha256))
    require(ci.get("parent")==PARENT,"H2_PUBLICATION_PARENT_DRIFT")
