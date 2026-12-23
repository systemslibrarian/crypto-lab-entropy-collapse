# Entropy Collapse Python kit

The same Challenge as on the page, on your own computer. You need Python 3.10 or newer and
nothing else.

## Start here

```bash
python3 run_game.py starters/recover.py               # the starter: it loses every game
python3 run_game.py solutions/seed_search.py          # the worked solution: it wins every game
python3 run_game.py my_attack.py --trials 20          # your own program, 1 to 20 games
python3 -m unittest discover -s tests -v              # the kit's own tests
```

Write your program in a copy of `starters/recover.py`. Its entry point is
`def recover(oracle) -> bytes:`.

## The game

A machine starts its HMAC_DRBG generator (SHA-256, NIST SP 800-90A) from a seed made of its MAC
address, its boot time and its process ID (PID). Only 12 bits of this seed are unknown. The machine
prints 16 bytes as a public nonce, and then it makes a 32-byte session key that it keeps secret.
Your program must find that session key.

Every game makes a new machine: a new random locally administered MAC address, a new boot window
that starts at some second in the last 24 hours, and a new hidden candidate index from 0 to 4095.

- `oracle.info()` returns a dictionary with the public values: `mac` (6 bytes), `base_time_sec`
  (the start of the boot window), `unknown_bits` (12), `public_nonce` (16 bytes), `key_bytes` (32)
  and `query_budget` (1). You may call it at most 2 times in a game.
- Candidate index `i` means PID = `i % 2048` (the low 11 bits) and boot time =
  `base_time_sec + i // 2048` (the remaining bit: 0 or 1 second later).
- The seed is SHA-256 of the 12 bytes MAC (6 bytes) ‖ boot time (4 bytes, big-endian) ‖ PID
  (2 bytes, big-endian). HMAC_DRBG starts from this seed alone, with no nonce and no
  personalization string. Its first output (16 bytes) is the public nonce. Its second output
  (32 bytes) is the session key. The starter has both steps as the functions `boot_seed` and
  `first_outputs`.
- `oracle.confirm(index)` returns the 16-byte nonce of candidate `index`. You may call it once
  in a game, with an integer from 0 to 4095.

## How to win

You win a game when both are true:

1. you return the exact 32-byte session key (as `bytes`; a list of 32 numbers from 0 to 255 also
   works), and
2. your program called `oracle.confirm(index)` with the hidden candidate index.

A wrong call (a third `info()`, a second `confirm`, an index that is not an integer from 0 to 4095),
a wrong return value, an error in your program or more than 4 seconds in one game ends the game as
an error, never as a win. This happens even when your program catches the error, and the batch stops
there, as on the page.

Without the idea, a program that confirms one random index wins about 1 game in 4,096, and a program
that guesses the 32 bytes wins 1 game in 2^256. A search of all 4,096 candidates wins every game.

## What is in the kit

- `run_game.py` plays fresh games and counts the wins. As on the page, your program runs in a
  separate Python process and gets an `oracle` with `info()` and `confirm(index)` only. The hidden
  index and the session key stay in the other process.
- `oracle.py` is the game: the same rules, limits, refusals and results as the page.
- `starters/recover.py` is the starter, with the boot model and the generator already written.
- `solutions/seed_search.py` is the worked solution, with comments.
- `labkit/helpers.py` has the helpers that the page also has: `hex`, `xor`, `blocks`, `concat`,
  `equal`, `complement` and `fill`.
- `fixtures/oracle-fixtures.json` is one game with known values. The page's tests and the kit's
  tests both reproduce it.
- `tests/` has the kit's tests.

This is a deliberately small teaching model of a starved boot seed. It is not an attack on
HMAC_DRBG: with a 32-byte seed from a real random source, there are 2^256 possible seeds and the
same search could never finish in practice.
