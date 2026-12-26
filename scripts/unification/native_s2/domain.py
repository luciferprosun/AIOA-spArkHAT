"""Read-only validation of the pinned VM and its exact S2 storage attachment."""

import hashlib
import re
import stat
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from runtime.mobile_gateway.wire import public_key
from runtime.red_hat.broker_protocol import require
from runtime.red_hat.role_storage import PersistentVolume
from scripts.unification.native_s2.storage import check_attached

CHANNEL = "org.aioa.native69.s2"
BARRIERS = {"C1": "after_ref_link", "C2": "effect_synced", "C3": "before_completion",
            "C4a": "witness_durable", "C4b": "writer_closed_durable_before_ack"}


@dataclass(frozen=True, slots=True)
class LaunchPlan:
    """Exact externally pinned input shared by the controller and guest."""

    vm_uuid: str
    session: str
    case: str
    volume: PersistentVolume
    boot_sha256: str
    source_sha: str
    tree: str
    authority_spki: str

    def __post_init__(self):
        fields = self.vm_uuid, self.session, self.case, self.boot_sha256, self.source_sha, self.tree, self.authority_spki
        require(all(type(data) is str for data in fields)
                and str(uuid.UUID(self.vm_uuid)) == self.vm_uuid
                and re.fullmatch("[0-9a-f]{32}", self.session) and self.case in BARRIERS
                and re.fullmatch("[0-9a-f]{64}", self.boot_sha256)
                and all(re.fullmatch("[0-9a-f]{40}", data) for data in (self.source_sha, self.tree))
                and type(self.volume) is PersistentVolume, "NATIVE_S2_PLAN")
        key = self.authority_spki.encode("ascii")
        public_key(self.authority_spki.strip())
        require(hashlib.sha256(key).hexdigest() == self.volume.authority_spki_sha256, "NATIVE_S2_AUTHORITY_PIN")

    @classmethod
    def from_dict(cls, data):
        require(type(data) is dict and set(data) == {"vm_uuid", "session", "case", "volume", "authority_spki",
                "boot_sha256", "source_sha", "tree"}
                and type(data["volume"]) is dict and set(data["volume"]) == {
                    "volume_sha256", "filesystem_uuid", "generation", "authority_spki_sha256"},
                "NATIVE_S2_PLAN")
        return cls(**{**data, "volume": PersistentVolume(**data["volume"])})


class _DomainTree(ET.TreeBuilder):
    def doctype(self, _name, _public_id, _system_id):
        require(False, "S2_DOMAIN_XML_DOCTYPE")


def _parsed_xml(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 512 * 1024, "S2_DOMAIN_XML_BOUNDS")
    domain = ET.fromstring(raw, parser=ET.XMLParser(target=_DomainTree()))
    require(domain.tag == "domain", "S2_DOMAIN_XML")
    for target in domain.findall("devices/channel/target"):
        if target.get("name") == CHANNEL:
            target.attrib.pop("state", None)
    canonical = ET.canonicalize(ET.tostring(domain, encoding="unicode")).encode("utf-8")
    return domain, hashlib.sha256(canonical).hexdigest()


def config_digest(raw):
    return _parsed_xml(raw)[1]


def inspect_xml(raw, plan, xml_pin, socket_dir, nbd_socket, root, *, cold_read):
    """Match the pinned Unix channel and exclusive controller generation."""
    require(type(plan) is LaunchPlan and type(cold_read) is bool, "NATIVE_S2_PLAN")
    domain, actual = _parsed_xml(raw)
    require(actual == xml_pin, "S2_DOMAIN_XML_CHANGED")
    require(domain.findtext("uuid") == plan.vm_uuid, "S2_DOMAIN_ID")
    channels = [node for node in domain.findall("devices/channel")
                if node.get("type") == "unix" and node.find("target") is not None
                and node.find("target").get("name") == CHANNEL]
    require(len(channels) == 1, "S2_DOMAIN_CHANNEL")
    channel = channels[0].find("source")
    require(channel is not None and channel.get("mode") == "bind" and channel.get("path"), "S2_DOMAIN_CHANNEL")
    path = Path(channel.get("path"))
    require(path.is_absolute() and path.parent.resolve(strict=True) == socket_dir.resolve(strict=True),
            "S2_DOMAIN_CHANNEL_PATH")

    volume = plan.volume
    prefix = f"{volume.volume_sha256}/{volume.generation}/"
    disks = [disk for disk in domain.findall("devices/disk")
             if (source := disk.find("source")) is not None and source.get("protocol") == "nbd"
             and (source.get("name") or "").startswith(prefix)]
    require(len(disks) == 1 and disks[0].get("type") == "network" and disks[0].get("device") == "disk",
            "S2_DOMAIN_VOLUME")
    disk = disks[0]
    require((disk.find("readonly") is not None) == cold_read, "S2_DOMAIN_POSTURE")
    hosts = disk.findall("source/host")
    driver = disk.find("driver")
    require(driver is not None and driver.get("type") == "raw" and driver.get("cache") in ("none", "directsync")
            and len(hosts) == 1 and hosts[0].get("transport") == "unix" and hosts[0].get("socket"),
            "S2_DOMAIN_FLUSH_MODEL")
    backend = Path(hosts[0].get("socket"))
    require(backend.is_absolute() and backend.samefile(nbd_socket)
            and stat.S_ISSOCK(nbd_socket.stat().st_mode), "S2_DOMAIN_BACKEND_SOCKET")
    check_attached(root, volume.volume_sha256, disk.find("source").get("name"),
                   posture="COLD_READ" if cold_read else "WRITER")
    return path
