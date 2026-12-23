"""Offline game for Entropy Collapse's boot-seed recovery Challenge.

run_game.py makes one fresh game with create_game() and keeps it in its own
process. Your program runs in a second process and only gets an `oracle` with
the two methods info() and confirm(index). The rules, limits, messages and
results here are the same as on the page.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import time
from dataclasses import dataclass, field

UNKNOWN_BITS = 12
CANDIDATE_SPACE = 1 << UNKNOWN_BITS
KEY_BYTES = 32
QUERY_BUDGET = 1
PUBLIC_LIMIT = 2
EXERCISES = ("session-key-recovery",)

# The page's explanations of a result (src/challenge/session-key-recovery.ts), word for word.
WIN_DETAIL = (
    "Your 32 bytes are the session key of this game, and you confirmed the candidate index "
    "that printed the public nonce."
)
UNCONFIRMED_DETAIL = (
    "Your 32 bytes are the right session key, but your program did not call oracle.confirm "
    "with the matching candidate index in this game."
)
WRONG_KEY_DETAIL = (
    "Your 32 bytes are not the session key of this game. The session key is the next 32 bytes "
    "that the generator makes after the public nonce."
)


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


class GameError(RuntimeError):
    """A broken rule. As on the page, it ends the game as an error, never as a win or a loss."""


@dataclass(frozen=True)
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict = field(default_factory=dict)


def _js_type(value) -> str:
    """The JavaScript name of a returned value's type, as the page's message gives it."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if value is None:
        return "undefined"
    return "object"


def _is_whole_number(value) -> bool:
    """True for what JavaScript's Number.isInteger accepts after the page's conversion.

    The page cannot tell 5 from 5.0, so both count as the integer 5. True and False stay
    booleans and are refused.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and value.is_integer()


def read_key(value) -> bytes:
    """Check a returned answer as the page does: exactly 32 bytes, or a list of 32 numbers 0 to 255."""
    where = "recover(oracle)"
    if not isinstance(value, (bytes, bytearray, list, tuple)):
        raise TypeError(
            f"{where} must be a byte array (Uint8Array or array of numbers 0\u2013255), but it is {_js_type(value)}."
        )
    out = bytearray()
    for index, item in enumerate(value):
        if isinstance(value, (bytes, bytearray)):
            out.append(item)
            continue
        if not _is_whole_number(item) or not 0 <= item <= 255:
            raise TypeError(f"{where}: byte {index} is not a whole number from 0 to 255.")
        out.append(int(item))
    if len(out) != KEY_BYTES:
        raise TypeError(
            f"Wrong length: {where} must be exactly {KEY_BYTES} bytes ({KEY_BYTES // 16} blocks), but you sent {len(out)}."
        )
    return bytes(out)


class SessionKeyRecoveryOracle:
    """One fresh game. Only info() and confirm(index) are given to your program."""

    def __init__(
        self,
        mac: bytes | None = None,
        base_time_sec: int | None = None,
        secret_index: int | None = None,
    ) -> None:
        # Fresh values from the operating system's cryptographic generator, as the page uses
        # crypto.getRandomValues: a locally administered unicast MAC address, a boot window
        # that starts at some second within the last day, and a uniform candidate index.
        self._mac = mac if mac is not None else bytes([(secrets.randbits(8) & 0xFE) | 0x02]) + secrets.token_bytes(5)
        self._base_time_sec = base_time_sec if base_time_sec is not None else int(time.time()) - secrets.randbelow(86_400)
        self._secret_index = secret_index if secret_index is not None else secrets.randbelow(CANDIDATE_SPACE)
        if len(self._mac) != 6:
            raise ValueError("mac must contain exactly six bytes")
        if not 0 <= self._base_time_sec < 0xFFFF_FFFF:
            raise ValueError("base_time_sec is outside the boot-window range")
        if not 0 <= self._secret_index < CANDIDATE_SPACE:
            raise ValueError("secret_index is outside the declared candidate space")
        self._public_nonce, self._session_key = outputs_for_candidate(
            self._mac, self._base_time_sec, self._secret_index
        )
        self._public_calls = 0
        self._confirm_calls = 0
        self._confirmed_index: int | None = None
        self._confirmed_nonce: bytes | None = None
        self._ended = False

    def _check_open(self) -> None:
        if self._ended:
            raise GameError("This game has ended. Start a fresh game.")

    def _fail(self, error: Exception):
        self._ended = True
        return error

    def info(self, argument=None) -> dict:
        """The public values of this game. Any argument is ignored, as on the page."""
        self._check_open()
        self._public_calls += 1
        if self._public_calls > PUBLIC_LIMIT:
            raise self._fail(GameError(f"This game allows at most {PUBLIC_LIMIT} calls to its public helper oracles."))
        return {
            "mac": self._mac,
            "base_time_sec": self._base_time_sec,
            "unknown_bits": UNKNOWN_BITS,
            "public_nonce": self._public_nonce,
            "key_bytes": KEY_BYTES,
            "query_budget": QUERY_BUDGET,
        }

    def confirm(self, index) -> bytes:
        """The 16-byte public nonce that candidate `index` would print first. One call per game."""
        self._check_open()
        # The page counts the call first and checks the index second.
        self._confirm_calls += 1
        if self._confirm_calls > QUERY_BUDGET:
            raise self._fail(GameError(
                f"Over budget: this game allows {QUERY_BUDGET} oracle call, and your program made call number "
                f"{self._confirm_calls} (oracle.confirm). The game ends as an error, never a win."
            ))
        if not _is_whole_number(index):
            raise self._fail(TypeError("oracle.confirm(index): candidate index must be an integer."))
        if not 0 <= index < CANDIDATE_SPACE:
            raise self._fail(ValueError(f"oracle.confirm(index): candidate index must be from 0 through {CANDIDATE_SPACE - 1}."))
        index = int(index)
        nonce, _ = outputs_for_candidate(self._mac, self._base_time_sec, index)
        self._confirmed_index = index
        self._confirmed_nonce = nonce
        return nonce

    def judge(self, answer) -> tuple[bool, bool]:
        """(exact session key, matching candidate confirmed), without ending the game."""
        key = read_key(answer)
        exact = hmac.compare_digest(key, self._session_key)
        confirmed = self._confirmed_index == self._secret_index and self._confirmed_nonce == self._public_nonce
        return exact, confirmed

    def finish(self, answer) -> Outcome:
        """Judge the returned answer once, with the page's titles and explanations."""
        self._check_open()
        try:
            exact, confirmed = self.judge(answer)
        except Exception as error:
            raise self._fail(error) from None
        self._ended = True
        won = exact and confirmed
        if won:
            detail = WIN_DETAIL
        elif exact:
            detail = UNCONFIRMED_DETAIL
        else:
            detail = WRONG_KEY_DETAIL
        return Outcome(
            won=won,
            title="Session key recovered" if won else "Session key rejected",
            detail=detail,
            record={
                "exact_session_key": exact,
                "confirmed_candidate": confirmed,
                "candidate_space": CANDIDATE_SPACE,
                "key_bytes": KEY_BYTES,
                "query_budget": QUERY_BUDGET,
            },
        )


def create_game(exercise: str = EXERCISES[0]) -> SessionKeyRecoveryOracle:
    """A fresh game, as the page makes one for every trial."""
    if exercise not in EXERCISES:
        raise ValueError(f"unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}")
    return SessionKeyRecoveryOracle()
