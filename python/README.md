# Entropy Collapse Python kit

Write `recover(oracle) -> bytes` and run it against the same bounded game as the browser:

```bash
python3 run_game.py --trials 6 --solution starters/recover.py
python3 run_game.py --trials 6 --solution solutions/seed_search.py
python3 -m unittest discover -s tests -v
```

`oracle.info()` returns a six-byte public MAC address, the public start of a boot-time window, the `12` unknown bits, a 16-byte public nonce, the required 32-byte key width and the one-call query budget. Candidate `i` maps to an early-boot PID in its low eleven bits and a boot-time offset in its remaining bit. The seed is SHA-256 of `MAC || big-endian uint32 boot time || big-endian uint16 PID`.

`oracle.confirm(index)` accepts one integer from `0` through `4095` and returns the authoritative candidate's first 16 HMAC_DRBG output bytes. `recover` must return the following 32-byte HMAC_DRBG output and wins only when both the key and confirmed candidate are exact.

Every trial samples a fresh locally administered MAC address, public boot window and uniform hidden candidate. Blind candidate selection succeeds with probability `1 / 4096`; blindly returning the correct 32-byte key succeeds with probability `2^-256`. The exhaustive reference solution should recover every declared trial. This is a deliberately bounded low-entropy teaching construction, not an attack on HMAC_DRBG.

The fixture in `fixtures/oracle-fixtures.json` is shared with the browser tests. The Python implementation uses only the standard library and independently reproduces the browser lab's boot-material encoding and SP 800-90A HMAC_DRBG mechanism.
