def recover(oracle) -> bytes:
    """Search every possible boot of the machine and keep the one that printed the public nonce."""
    public = oracle.info()
    # The seed has only 12 unknown bits, so there are only 2**12 = 4,096 possible boots.
    for index in range(1 << public["unknown_bits"]):
        # Rebuild this candidate's seed and run the real generator from it, as the machine did.
        nonce, key = first_outputs(boot_seed(public["mac"], public["base_time_sec"], index))
        # The generator is deterministic: the right seed prints exactly the public nonce.
        # A wrong seed matches 16 bytes only by chance, about 4,096 / 2**128 of the time.
        if nonce == public["public_nonce"]:
            oracle.confirm(index)  # the one allowed call, spent on the index we found
            # The same generator makes the session key right after the nonce.
            return key
    return bytes(public["key_bytes"])


# The machine's boot model and its generator, the same as in the starter.

import hashlib
import hmac


def boot_seed(mac: bytes, base_time_sec: int, index: int) -> bytes:
    """The seed of candidate `index`: SHA-256 of MAC || boot time || PID (12 bytes)."""
    pid = index % 2048                          # low 11 bits: the process ID
    boot_time = base_time_sec + index // 2048   # high bit: 0 or 1 second after the window start
    material = mac + boot_time.to_bytes(4, "big") + pid.to_bytes(2, "big")
    return hashlib.sha256(material).digest()


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _update(K: bytes, V: bytes, data: bytes) -> tuple:
    """HMAC_DRBG's update step (NIST SP 800-90A, HMAC_DRBG with SHA-256)."""
    K = _hmac(K, V + b"\x00" + data)
    V = _hmac(K, V)
    if data:
        K = _hmac(K, V + b"\x01" + data)
        V = _hmac(K, V)
    return K, V


def first_outputs(seed: bytes) -> tuple:
    """Start HMAC_DRBG from the seed alone and return (16-byte nonce, 32-byte key)."""
    K, V = _update(bytes(32), bytes([1]) * 32, seed)  # instantiate
    V = _hmac(K, V)                                   # first generate call: 16 bytes
    nonce = V[:16]
    K, V = _update(K, V, b"")
    V = _hmac(K, V)                                   # second generate call: 32 bytes
    return nonce, V
