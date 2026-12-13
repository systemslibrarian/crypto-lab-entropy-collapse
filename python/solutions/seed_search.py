"""Reference exhaustive search over the declared boot-seed candidate space."""

import hashlib
import hmac
import struct


class _HmacDrbg:
    def __init__(self, seed: bytes):
        self.key = bytes(32)
        self.value = bytes([1]) * 32
        self._update(seed)

    def _mac(self, data: bytes) -> bytes:
        return hmac.new(self.key, data, hashlib.sha256).digest()

    def _update(self, data: bytes) -> None:
        self.key = self._mac(self.value + b"\x00" + data)
        self.value = self._mac(self.value)
        if data:
            self.key = self._mac(self.value + b"\x01" + data)
            self.value = self._mac(self.value)

    def generate(self, length: int) -> bytes:
        output = bytearray()
        while len(output) < length:
            self.value = self._mac(self.value)
            output.extend(self.value)
        self._update(b"")
        return bytes(output[:length])


def _outputs(mac: bytes, base_time_sec: int, index: int, unknown_bits: int) -> tuple[bytes, bytes]:
    pid_bits = min(11, unknown_bits)
    pid_mask = (1 << pid_bits) - 1
    pid = index & pid_mask
    time_offset = index // (pid_mask + 1)
    material = mac + struct.pack(">IH", (base_time_sec + time_offset) & 0xFFFF_FFFF, pid)
    drbg = _HmacDrbg(hashlib.sha256(material).digest())
    return drbg.generate(16), drbg.generate(32)


def recover(oracle) -> bytes:
    public = oracle.info()
    for index in range(1 << public["unknown_bits"]):
        nonce, key = _outputs(
            public["mac"], public["base_time_sec"], index, public["unknown_bits"]
        )
        if hmac.compare_digest(nonce, public["public_nonce"]):
            if hmac.compare_digest(oracle.confirm(index), public["public_nonce"]):
                return key
    return bytes(public["key_bytes"])

