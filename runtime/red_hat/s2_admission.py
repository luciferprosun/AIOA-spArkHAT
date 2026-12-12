"""Short-lived, challenge-bound off-guest admission for the S2 broker only."""

import hashlib
import secrets
import socket
from dataclasses import dataclass

from runtime.memory_patch.persistence.ports import transaction_active
from runtime.red_hat.authenticated_boundary import _open_seal
from runtime.red_hat.broker_protocol import digest, read_frame, require, send_frame
from runtime.red_hat.execution_binding import NativeRoleExecutionBinding
from runtime.red_hat.s2_continuity import boot_hash

WRITER_SCHEMA = "aioa.native.s2-writer-readback.v1"


@dataclass(frozen=True, slots=True)
class WriterAdmission:
    """A query-only management relay provisioned by the qualification supervisor."""

    channel: socket.socket
    spki_bytes: bytes

    def check(self, storage, binding):
        require(not transaction_active() and type(binding) is NativeRoleExecutionBinding,
                "NATIVE_S2_WRITER_PINS")
        binding.require_role_storage(storage)
        storage.require_role("broker")
        volume = storage.persistent
        observed_boot = boot_hash()
        require(volume is not None and hashlib.sha256(binding.boot_id.encode("ascii")).hexdigest() == observed_boot
                and type(self.spki_bytes) is bytes and 0 < len(self.spki_bytes) <= 8192
                and hashlib.sha256(self.spki_bytes).hexdigest() == volume.authority_spki_sha256
                and type(self.channel) is socket.socket and self.channel.family == socket.AF_UNIX
                and self.channel.type == socket.SOCK_STREAM, "NATIVE_S2_WRITER_PINS")
        query = {"schema": WRITER_SCHEMA, "storage_sha256": storage.digest, "volume_sha256": volume.volume_sha256,
                 "generation": volume.generation, "boot_sha256": observed_boot, "exact_ref": storage.exact_ref,
                 "binding_sha256": digest(binding.to_wire()), "challenge": secrets.token_hex(32)}
        send_frame(self.channel, query)
        payload = _open_seal(read_frame(self.channel), self.spki_bytes.decode("ascii").strip(),
                             WRITER_SCHEMA)
        require(payload == query, "NATIVE_S2_WRITER_SCOPE")
