def recover(oracle) -> bytes:
    """Inspect the public trial data, then replace the placeholder."""
    public = oracle.info()
    _mac = public["mac"]
    _base_time_sec = public["base_time_sec"]
    _unknown_bits = public["unknown_bits"]
    _public_nonce = public["public_nonce"]
    return bytes(32)

