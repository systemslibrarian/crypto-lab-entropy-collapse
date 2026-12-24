# Entropy Collapse

**Seed provenance & RNG state duplication · NIST SP 800-90A / 90B / 90C**

A browser demo about the failure mode where the cryptography is flawless and the system
is compromised anyway. It implements the real **HMAC_DRBG mechanism** from NIST SP
800-90A inside a teaching wrapper and never modifies its math. Everything alarming comes
from the *seed*: duplicate complete state and two machines can become one; starve the
input distribution and the output can become guessable.

> The generator did nothing wrong. Nobody attacked it.

## What It Is

- **Primitives (real, hand-rolled, inspectable):** SHA-256 (FIPS 180-4), HMAC-SHA256
  (FIPS 198-1 / RFC 2104), and the **HMAC_DRBG mechanism** (NIST SP 800-90A Rev. 1,
  §10.1.2) with SHA-256. These are checked against **NIST CAVP and RFC known-answer
  vectors** — see _Build & Verify_. The teaching API is not a validated RBG module.
- **The problem:** SP 800-90A's guarantees are *conditional on the entropy input*. A DRBG
  is deterministic. If two machines share complete state (VM clone or forked process),
  the same future reseeds, additional inputs and request schedule produce matching output.
  Independent fresh input or a different schedule can change it.
- **Security model:** a teaching demo, **not production crypto**. All key material is
  generated per session, in memory, and never stored or transmitted. The recoveries you
  run are genuine brute force against the real generator — they are only feasible because
  the *seed space* is modelled as small, never because a primitive is weak.
- **Challenge:** write `recover(oracle) -> bytes` in Python, run it against fresh machines
  whose boot seed has only 12 unknown bits, and measure how often it returns the exact
  32-byte session key.
- **Verdict separation:** every panel shows two independent indicators — the
  **cryptographic result** (the DRBG is correct) and the **security verdict** (the system
  is compromised). Color tracks system integrity, so a byte-identical "match" renders as an
  **alarm**, never as green success.

## Exhibits

1. **Clone the machine, clone every secret** *(the headline)* — snapshot one DRBG's state,
   restore it onto Server A and Server B, and watch every nonce and key come out
   byte-identical. Separates the two consequences precisely: the shared **session key**
   ends confidentiality outright, while the shared **nonce** lets an attacker recover the
   ECDSA **signing (authentication) key** by algebra on two signatures — handed off to the
   sibling [ecdsa-forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/), not
   rebuilt here.
2. **fork() safety** — a parent seeds, forks, and the child that forgets to reseed emits the
   parent's next output exactly; the child that reseeds does not.
3. **Starve the seed, enumerate the key** *(break-it-yourself)* — a slider drops the seed's
   modeled entropy from a uniform 256-bit seed down to a headless boot; the search space collapses from
   2^256 to something enumerable; at or below 2^16 you brute-force the seed **live** against the
   real DRBG and recover the session key it kept secret.
4. **The reseed that wasn't** — the public 256-bit wrapper rejects an empty/short entropy
   input before mutation. A separately named raw teaching path deliberately bypasses that
   boundary to model a broken source integration: it resets the counter while an attacker
   keeps predicting, because no fresh entropy went in.
5. **This already happened** — the Debian OpenSSL PRNG (CVE-2008-0166) and the 2012 "Mining
   Your Ps and Qs" survey, stated with exact numbers.
6. **Challenge** — search the same boot-material model in your own Python program, confirm the
   one matching seed candidate, and return the next HMAC_DRBG session key exactly.

## Challenge: recover the next session key

Every game makes a new machine with a random MAC address, a random boot window in the last
24 hours and a hidden candidate index from 0 to 4,095 (11 bits of PID and 1 bit of boot time).
The seed is SHA-256 of MAC ‖ boot time (4 bytes, big-endian) ‖ PID (2 bytes, big-endian), and
the lab's real HMAC_DRBG starts from it alone.

- **Your program receives** an `oracle` with `info()` (the MAC, the start of the boot window,
  the 12 unknown bits, the 16-byte public nonce, the key length and the budget; at most 2 calls)
  and `confirm(index)` (the 16-byte nonce of one candidate; 1 call).
- **It returns** the 32-byte session key: the generator's next output after the public nonce.
- **It wins** when the key is exact and it called `confirm` with the hidden index. A broken rule,
  an error or more than 4 seconds ends the game as an error, never as a win.
- **Predicted results:** the worked search of all 4,096 candidates wins 10 of 10 games. The
  starter wins none. Without the search, a program that confirms one random index wins with a
  chance of 1/4,096, and a guessed key with a chance of 2^-256. With the 32-byte CSPRNG seed of
  Chapter 3, the same search would have 2^256 candidates.
- **The Python kit** (`python/`, also a download on the page) plays the same games offline with
  `python3 run_game.py <your program>`. Your program runs in a separate process and gets only
  `info()` and `confirm(index)`. The rules, the limits, the oracle's refusals and the result texts
  are the page's.

## When to Use It

- **Use it** to teach why entropy/seed provenance is a first-class security property, and
  why "the RNG passed its statistical tests" proves nothing about seed uniqueness.
- **Do NOT use it** as a source of randomness, a production DRBG, or evidence that any
  specific deployment is safe. It is a teaching model; the VM snapshot and boot-entropy
  pieces are explicitly labelled as models.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-entropy-collapse/** (deployed from
`main` via GitHub Pages). You can: run the clone and watch both streams stay identical,
diverge Server B with fresh entropy, drag the entropy slider and brute-force a real seed,
fork a process, and compare a proper reseed with the explicit failed-source raw mechanism
model — each with its own crypto-result and security-verdict indicators.

## What Can Go Wrong

The whole demo is a catalogue of what goes wrong when the seed is not unique or not
unpredictable: cloned VM images, forked processes without post-fork reseed, boot-time
entropy holes, and reseeds whose entropy source silently fails. In every case the DRBG is
correct and the system is broken — which is the entire lesson.

## Real-World Usage

- **Debian OpenSSL, 2006–2008 (CVE-2008-0166):** a Debian patch left essentially only the
  process ID varying in the PRNG input. [Yilek et al.](https://cse.ucsd.edu/~hovav/dist/debiankey.pdf)
  enumerated **32,768 PID values** on
  each of three platforms and under three `.rnd`-file conditions: **294,912 candidate
  keys per key size**. Keys generated from September 2006 to 13 May 2008 were affected.
  Installing the fixed package prevented new weak keys; already-generated long-lived keys
  also had to be replaced.
- **"Mining Your Ps and Qs" (Heninger, Durumeric, Wustrow, Halderman, USENIX Security
  2012):** **0.75%** of TLS certificates shared keys from insufficient entropy; the authors
  computed private **RSA** keys for **0.50%** of TLS hosts (GCD of shared moduli) and
  **0.03%** of SSH hosts, and private **DSA** keys for **1.03%** of SSH hosts (repeated
  signature nonces). Root cause: a boot-time entropy hole, overwhelmingly on headless/
  embedded devices.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173
npm test           # unit tests + KATs, then the Python kit's tests
npm run build      # type-check + production bundle
npm run test:a11y  # browser gates against the built site: functional claims + axe WCAG A/AA
npm run test:python # the Python kit's tests only
```

The downloadable `python/` kit contains the same game as the page, a fixture, the starter,
the worked solution and a local game runner. It uses only Python's standard library.
The deployed workspace pins shared component release `2026.12.10.1` at immutable commit
`b70969fc88ded0ca8c983a9d1874f720072fbbd8` and self-hosts Pyodide `314.0.8`.

## Build & Verify

The eight HMAC_DRBG known-answer tests supply fixed inputs and compare the generator’s output against published bytes. There are two cases for each combination of personalization and additional input. These tests check the deterministic mechanism under the covered conditions. Assessing the unpredictability of the original noise source requires evidence about the source itself. [Generator tests](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators) and [NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final).

- **51 unit tests (Vitest), all passing**, including:
  - **8 NIST CAVP HMAC_DRBG (SHA-256) known-answer vectors** — all four
    personalization × additional-input option groups, each with reseed
    (`src/crypto/nist_drbg_vectors.ts`, run by `src/crypto/hmac_drbg.test.ts`).
  - **4 SHA-256 KATs** (FIPS 180-4) and **4 HMAC-SHA256 KATs** (RFC 4231).
  - Behavioural invariants: complete-state determinism, clone byte-equality, fork
    inheritance, public reseed rejection with unchanged state, failed-source raw-mechanism
    predictability, and live seed recovery against the real DRBG.
  - The Challenge contract, independent browser/Python fixture, exact key and confirmation
    checks, what `info()` discloses, the call limits, fresh random values in every game, the
    result explanations, malformed returns and invalid platform samples.
- **24 Python tests** of the kit (run by `npm test`): the fixture, the solution, the starter and two
  controls, every refusal of the page, the separate process that keeps the game out of the
  student's reach, a process that ends early, the time limit and fresh games.
- **Production browser gate (26 Playwright specs):** drives the built
  page in Chromium and asserts what it claims — that both restored servers log byte-identical
  output and that the "N of M IDENTICAL" tally is that comparison; that Server B's fresh
  entropy diverges every field; that each fork child's "N of M bytes match" tally equals the
  hex printed beside it; that the explicit failed-source mechanism model keeps the attacker
  in lockstep while the health counter reads exactly as fresh as a proper reseed's; that every slider stop's keyspace,
  meter and sweep-time agree at the quoted 10,000 candidates/second; and that the seed the
  brute force recovers is **SHA-256 of the boot material the page published**, found at the
  guess index its own boot-time/PID readout implies. The Challenge specs add real Pyodide
  recovery, the negative control and two controls with one part of the idea removed, refusals
  that end the game even when caught, result lifecycle, timeout recovery, runtime-load failure,
  loading the panel when a reader scrolls to it, the Run button's text contrast, code-only
  sharing, standard placement and legacy deep links, those of Further reading included.
- **Accessibility gate:** `@axe-core/playwright` scans the production build in the lab's
  reachable dark theme at desktop and phone widths, including a Challenge result and error,
  for zero WCAG 2.1 A/AA violations; the GitHub Pages deploy is blocked if the gate fails.

```bash
npm test && npm run build && npm run test:a11y
```

## Performance

Seed enumeration runs the real DRBG per candidate at roughly 10,000 candidates/second in a
browser, chunked so the UI stays responsive. Live recovery is capped at a 2^16 search space
(a few seconds); larger spaces report their projected time and are deliberately left un-run
to show where safety begins.

## System construction bridge

The live demo now links the [SP 800-90C final](https://csrc.nist.gov/pubs/sp/800/90/c/final) construction classes to source health, conditioning and fresh-input dependencies. DRBG Arena’s class chooser is a source-request model, not a validated RBG or a replacement for the existing compromise experiments.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Clone the machine, clone every secret, The reseed that was not, Challenge.** Elaine B. Barker and John M. Kelsey, “Recommendation for Random Number Generation Using Deterministic Random Bit Generators,” NIST Special Publication 800-90A Revision 1, 2015. [doi:10.6028/NIST.SP.800-90Ar1](https://doi.org/10.6028/NIST.SP.800-90Ar1). Clone the machine, clone every secret: The state and generate procedures show why equal complete state plus equal future inputs and request schedules produces equal output. The reseed that was not: The reseed procedure makes fresh entropy input a precondition rather than something a counter reset can supply. Challenge: The HMAC_DRBG instantiate and generate algorithms are the exact deterministic mechanism the exercise reproduces.
- **Clone the machine, clone every secret.** Katherine Q. Ye, Matthew Green, Naphat Sanguansin, Lennart Beringer, Adam Petcher and Andrew W. Appel, “Verified Correctness and Security of mbedTLS HMAC-DRBG,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security, 2017, pp. 2007–2020. [doi:10.1145/3133956.3133974](https://doi.org/10.1145/3133956.3133974). Clone the machine, clone every secret: Proves with machine-checked proofs that HMAC-DRBG output is pseudorandom and that the mbedTLS C code implements its specification, the mechanism this lab runs unchanged while only its seed goes wrong.
- **Clone the machine, clone every secret, fork() safety.** Felix Dörre and Vladimir Klebanov, “Practical Detection of Entropy Loss in Pseudo-Random Number Generators,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 678–689. [doi:10.1145/2976749.2978369](https://doi.org/10.1145/2976749.2978369). Clone the machine, clone every secret: The state-compromise model explains how entropy loss can remain invisible in individual output streams. fork() safety: The fork analysis treats duplicated generator state as a concrete operational route to repeated output.
- **Clone the machine, clone every secret.** Adam Everspaugh, Yan Zhai, Robert Jellinek, Thomas Ristenpart and Michael M. Swift, “Not-So-Random Numbers in Virtualized Linux and the Whirlwind RNG,” 2014 IEEE Symposium on Security and Privacy, 2014, pp. 559–574. [doi:10.1109/sp.2014.42](https://doi.org/10.1109/sp.2014.42). Clone the machine, clone every secret: Measures the Linux RNG on Xen, VMware and Amazon EC2 and shows it can output the exact same bits each time a virtual machine resumes from the same snapshot, the real-world case of the Clone exhibit.
- **Starve the seed, enumerate the key, The reseed that was not, Challenge.** Meltem Sönmez Turan, Elaine Barker, John Kelsey, Kerry A. McKay, Mary L. Baish and Mike Boyle, “Recommendation for the Entropy Sources Used for Random Bit Generation,” NIST Special Publication 800-90B, 2018. [doi:10.6028/NIST.SP.800-90B](https://doi.org/10.6028/NIST.SP.800-90B). Starve the seed, enumerate the key: The source model and min-entropy requirements distinguish input unpredictability from the length of an input buffer. The reseed that was not: The health-test requirements explain why an entropy-source failure must be detected before its output is trusted. Challenge: The entropy-source distinction motivates declaring the toy candidate distribution instead of treating byte count as entropy.
- **Starve the seed, enumerate the key, This already happened, Challenge.** Nadia Heninger, Zakir Durumeric, Eric Wustrow and J. Alex Halderman, “Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices,” 21st USENIX Security Symposium, 2012, pp. 205–220. [Official source (no DOI)](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger). Starve the seed, enumerate the key: The embedded-device measurements connect weak boot-time entropy to recoverable RSA and DSA private keys. This already happened: The survey reports the scoped TLS and SSH weak-key measurements reproduced in the incident exhibit. Challenge: The boot-time failure mode motivates the public machine identifiers and bounded early-boot candidate space.
- **The reseed that was not.** Yevgeniy Dodis, David Pointcheval, Sylvain Ruhault, Damien Vergnaud and Daniel Wichs, “Security Analysis of Pseudo-Random Number Generators with Input: /dev/random is not Robust,” Proceedings of the 2013 ACM SIGSAC Conference on Computer and Communications Security, 2013, pp. 647–658. [doi:10.1145/2508859.2516653](https://doi.org/10.1145/2508859.2516653). The reseed that was not: Defines when a generator with input recovers from a state compromise as fresh entropy is mixed in, and shows that Linux /dev/random and /dev/urandom fall short of it, the recovery the Reseed exhibit’s failed entropy source never delivers.
- **This already happened.** Scott Yilek, Eric Rescorla, Hovav Shacham, Brandon Enright and Stefan Savage, “When private keys are public,” Proceedings of the 9th ACM SIGCOMM Conference on Internet Measurement, 2009, pp. 15–27. [doi:10.1145/1644893.1644896](https://doi.org/10.1145/1644893.1644896). This already happened: The enumeration records the Debian key populations and why installing fixed software did not replace already-generated keys.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [DRBG Arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/)
- [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)
- [Time Trust](https://systemslibrarian.github.io/crypto-lab-time-trust/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- [ecdsa-forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/) — nonce reuse
  and nonce collision recovering ECDSA signing keys (the downstream of the clone panel).
- [drbg-arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/) — DRBG internals
  and the SP 800-22 statistical suite (out of scope here).
- [corrupted-oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/) — a
  *deliberately sabotaged* generator (malice, where this lab is accident).
- [Time Trust](https://systemslibrarian.github.io/crypto-lab-time-trust/) — an
  unauthenticated clock feeding an authenticated check: the same shape as an unauthenticated
  seed.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
