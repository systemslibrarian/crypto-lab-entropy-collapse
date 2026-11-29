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
2. **Starve the seed, enumerate the key** *(break-it-yourself)* — a slider drops the seed's
   modeled entropy from a uniform 256-bit seed down to a headless boot; the search space collapses from
   2^256 to something enumerable; at or below 2^16 you brute-force the seed **live** against the
   real DRBG and recover the session key it kept secret.
3. **fork() safety** — a parent seeds, forks, and the child that forgets to reseed emits the
   parent's next output exactly; the child that reseeds does not.
4. **The reseed that wasn't** — the public 256-bit wrapper rejects an empty/short entropy
   input before mutation. A separately named raw teaching path deliberately bypasses that
   boundary to model a broken source integration: it resets the counter while an attacker
   keeps predicting, because no fresh entropy went in.
5. **This already happened** — the Debian OpenSSL PRNG (CVE-2008-0166) and the 2012 "Mining
   Your Ps and Qs" survey, stated with exact numbers.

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
npm test           # unit tests + KATs
npm run build      # type-check + production bundle
npm run test:a11y  # browser gates against the built site: functional claims + axe WCAG A/AA
```

## Related Demos

- [ecdsa-forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/) — nonce reuse
  and nonce collision recovering ECDSA signing keys (the downstream of the clone panel).
- [drbg-arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/) — DRBG internals
  and the SP 800-22 statistical suite (out of scope here).
- [corrupted-oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/) — a
  *deliberately sabotaged* generator (malice, where this lab is accident).
- [Time Trust](https://systemslibrarian.github.io/crypto-lab-time-trust/) — an
  unauthenticated clock feeding an authenticated check: the same shape as an unauthenticated
  seed.

## Build & Verify

The eight HMAC_DRBG known-answer tests supply fixed inputs and compare the generator’s output against published bytes. There are two cases for each combination of personalization and additional input. These tests check the deterministic mechanism under the covered conditions. Assessing the unpredictability of the original noise source requires evidence about the source itself. [Generator tests](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators) and [NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final).

- **35 unit tests (Vitest), all passing**, including:
  - **8 NIST CAVP HMAC_DRBG (SHA-256) known-answer vectors** — all four
    personalization × additional-input option groups, each with reseed
    (`src/crypto/nist_drbg_vectors.ts`, run by `src/crypto/hmac_drbg.test.ts`).
  - **4 SHA-256 KATs** (FIPS 180-4) and **4 HMAC-SHA256 KATs** (RFC 4231).
  - Behavioural invariants: complete-state determinism, clone byte-equality, fork
    inheritance, public reseed rejection with unchanged state, failed-source raw-mechanism
    predictability, and live seed recovery against the real DRBG.
- **Functional browser gate (12 Playwright specs, `e2e/claims.spec.ts`):** drives the built
  page in Chromium and asserts what it claims — that both restored servers log byte-identical
  output and that the "N of M IDENTICAL" tally is that comparison; that Server B's fresh
  entropy diverges every field; that each fork child's "N of M bytes match" tally equals the
  hex printed beside it; that the explicit failed-source mechanism model keeps the attacker
  in lockstep while the health counter reads exactly as fresh as a proper reseed's; that every slider stop's keyspace,
  meter and sweep-time agree at the quoted 10,000 candidates/second; and that the seed the
  brute force recovers is **SHA-256 of the boot material the page published**, found at the
  guess index its own boot-time/PID readout implies.
- **Accessibility gate:** `@axe-core/playwright` scans the production build for zero WCAG
  2.1 A/AA violations in **both** themes; the GitHub Pages deploy is blocked if either
  browser gate fails.

```bash
npm test && npm run build && npm run test:a11y
```

## Performance

Seed enumeration runs the real DRBG per candidate at roughly 10,000 candidates/second in a
browser, chunked so the UI stays responsive. Live recovery is capped at a 2^16 search space
(a few seconds); larger spaces report their projected time and are deliberately left un-run
to show where safety begins.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## System construction bridge

The live demo now links the [SP 800-90C final](https://csrc.nist.gov/pubs/sp/800/90/c/final) construction classes to source health, conditioning and fresh-input dependencies. DRBG Arena’s class chooser is a source-request model, not a validated RBG or a replacement for the existing compromise experiments.
