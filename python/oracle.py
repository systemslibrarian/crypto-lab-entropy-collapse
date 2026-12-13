"""Offline oracle for Entropy Collapse's bounded boot-seed recovery game."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import time

UNKNOWN_BITS = 12
CANDIDATE_SPACE = 1 << UNKNOWN_BITS
KEY_BYTES = 32
QUERY_BUDGET = 1


class HmacDrbg:
    """The SP 800-90A HMAC_DRBG mechanism used by the browser lab."""

    def __init__(self, entropy_input: bytes):
        self._key = bytes(32)
        self._value = bytes([1]) * 32
        self._update(entropy_input)

    def _hmac(self, data: bytes) -> bytes:
        return hmac.new(self._key, data, hashlib.sha256).digest()

    def _update(self, provided_data: bytes) -> None:
        self._key = self._hmac(self._value + b"\x00" + provided_data)
        self._value = self._hmac(self._value)
        if not provided_data:
            return
        self._key = self._hmac(self._value + b"\x01" + provided_data)
        self._value = self._hmac(self._value)

    def generate(self, length: int) -> bytes:
        output = bytearray()
        while len(output) < length:
            self._value = self._hmac(self._value)
            output.extend(self._value)
        self._update(b"")
        return bytes(output[:length])


def decode_candidate(index: int, unknown_bits: int = UNKNOWN_BITS) -> tuple[int, int]:
    pid_bits = min(11, unknown_bits)
    pid_mask = (1 << pid_bits) - 1
    return index // (pid_mask + 1), index & pid_mask


def boot_material(mac: bytes, base_time_sec: int, index: int, unknown_bits: int = UNKNOWN_BITS) -> bytes:
    time_offset, pid = decode_candidate(index, unknown_bits)
    return mac + struct.pack(">IH", (base_time_sec + time_offset) & 0xFFFF_FFFF, pid)


def outputs_for_candidate(
    mac: bytes,
    base_time_sec: int,
    index: int,
    unknown_bits: int = UNKNOWN_BITS,
) -> tuple[bytes, bytes]:
    seed = hashlib.sha256(boot_material(mac, base_time_sec, index, unknown_bits)).digest()
    drbg = HmacDrbg(seed)
    public_nonce = drbg.generate(16)
    session_key = drbg.generate(KEY_BYTES)
    return public_nonce, session_key


class SessionKeyRecoveryOracle:
    def __init__(
        self,
        mac: bytes | None = None,
        base_time_sec: int | None = None,
        secret_index: int | None = None,
    ) -> None:
        self._mac = mac if mac is not None else bytes([(secrets.randbits(8) & 0xFE) | 0x02]) + secrets.token_bytes(5)
        self._base_time_sec = base_time_sec if base_time_sec is not None else int(time.time()) - secrets.randbelow(86_400)
        self._secret_index = secret_index if secret_index is not None else secrets.randbelow(CANDIDATE_SPACE)
        if len(self._mac) != 6:
            raise ValueError("mac must contain exactly six bytes")
        if not 0 <= self._secret_index < CANDIDATE_SPACE:
            raise ValueError("secret_index is outside the declared candidate space")
        self._public_nonce, self._session_key = outputs_for_candidate(
            self._mac, self._base_time_sec, self._secret_index
        )
        self._public_calls = 0
        self._confirm_calls = 0
        self._confirmed_index: int | None = None

    def info(self) -> dict:
        self._public_calls += 1
        if self._public_calls > 2:
            raise RuntimeError("Over public-call limit: info may be called twice")
        return {
            "mac": self._mac,
            "base_time_sec": self._base_time_sec,
            "unknown_bits": UNKNOWN_BITS,
            "public_nonce": self._public_nonce,
            "key_bytes": KEY_BYTES,
            "query_budget": QUERY_BUDGET,
        }

    def confirm(self, index: int) -> bytes:
        if type(index) is not int:
            raise TypeError("candidate index must be an integer")
        if not 0 <= index < CANDIDATE_SPACE:
            raise ValueError(f"candidate index must be from 0 through {CANDIDATE_SPACE - 1}")
        self._confirm_calls += 1
        if self._confirm_calls > QUERY_BUDGET:
            raise RuntimeError("Over budget: confirm may be called once")
        self._confirmed_index = index
        nonce, _ = outputs_for_candidate(self._mac, self._base_time_sec, index)
        return nonce

    def judge(self, answer: bytes) -> tuple[bool, bool]:
        if not isinstance(answer, bytes) or len(answer) != KEY_BYTES:
            raise TypeError("recover must return exactly 32 bytes")
        return hmac.compare_digest(answer, self._session_key), self._confirmed_index == self._secret_index

