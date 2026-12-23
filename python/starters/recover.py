def recover(oracle) -> bytes:
    """Return the 32-byte session key of this game."""
    public = oracle.info()
    mac = public["mac"]                      # 6 bytes, public
    base_time_sec = public["base_time_sec"]  # start of the boot window, public
    public_nonce = public["public_nonce"]    # the first 16 bytes the machine printed
    print(public)

    # Every candidate index from 0 to 4095 is one possible boot of the machine.
    # For one index you can compute what that boot would print:
    #     nonce, key = first_outputs(boot_seed(mac, base_time_sec, index))
    # oracle.confirm(index) returns the nonce of one candidate. You may call it
    # only once, and you win only if you call it with the right index.

    # TODO: find the index whose nonce equals public_nonce, call
    # oracle.confirm(index), and return that candidate's 32-byte key.
    return bytes(32)


# The machine's boot model and its generator, the same as on the page.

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
