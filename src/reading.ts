import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments'

/** Relevant sections were read from the Master Catalog copies before these
 * notes were written. Metadata was verified on 13 December 2026. */
export const READING_DATA = {
  papers: {
    drbg: {
      doi: '10.6028/NIST.SP.800-90Ar1',
      cite: 'Elaine B. Barker and John M. Kelsey, “Recommendation for Random Number Generation Using Deterministic Random Bit Generators,” NIST Special Publication 800-90A Revision 1, 2015',
      short: 'Barker and Kelsey (2015)',
      library: 'CL11482',
      checkedUtc: '2026-12-13',
    },
    entropy: {
      doi: '10.6028/NIST.SP.800-90B',
      cite: 'Meltem Sönmez Turan, Elaine Barker, John Kelsey, Kerry A. McKay, Mary L. Baish and Mike Boyle, “Recommendation for the Entropy Sources Used for Random Bit Generation,” NIST Special Publication 800-90B, 2018',
      short: 'Turan et al. (2018)',
      library: 'CL11467',
      checkedUtc: '2026-12-13',
    },
    detection: {
      doi: '10.1145/2976749.2978369',
      cite: 'Felix Dörre and Vladimir Klebanov, “Practical Detection of Entropy Loss in Pseudo-Random Number Generators,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 678–689',
      short: 'Dörre and Klebanov (2016)',
      library: 'CL11361',
      checkedUtc: '2026-12-13',
    },
    mining: {
      url: 'https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger',
      cite: 'Nadia Heninger, Zakir Durumeric, Eric Wustrow and J. Alex Halderman, “Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices,” 21st USENIX Security Symposium, 2012, pp. 205–220',
      short: 'Heninger et al. (2012)',
      library: 'CL21358',
      checkedUtc: '2026-12-13',
    },
    debian: {
      doi: '10.1145/1644893.1644896',
      cite: 'Scott Yilek, Eric Rescorla, Hovav Shacham, Brandon Enright and Stefan Savage, “When private keys are public,” Proceedings of the 9th ACM SIGCOMM Conference on Internet Measurement, 2009, pp. 15–27',
      short: 'Yilek et al. (2009)',
      library: 'CL21380',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    clone: [
      { paper: 'drbg', why: 'The state and generate procedures show why equal complete state plus equal future inputs and request schedules produces equal output.' },
      { paper: 'detection', why: 'The state-compromise model explains how entropy loss can remain invisible in individual output streams.' },
    ],
    fork: [
      { paper: 'detection', why: 'The fork analysis treats duplicated generator state as a concrete operational route to repeated output.' },
    ],
    entropy: [
      { paper: 'entropy', why: 'The source model and min-entropy requirements distinguish input unpredictability from the length of an input buffer.' },
      { paper: 'mining', why: 'The embedded-device measurements connect weak boot-time entropy to recoverable RSA and DSA private keys.' },
    ],
    reseed: [
      { paper: 'drbg', why: 'The reseed procedure makes fresh entropy input a precondition rather than something a counter reset can supply.' },
      { paper: 'entropy', why: 'The health-test requirements explain why an entropy-source failure must be detected before its output is trusted.' },
    ],
    history: [
      { paper: 'debian', why: 'The enumeration records the Debian key populations and why installing fixed software did not replace already-generated keys.' },
      { paper: 'mining', why: 'The survey reports the scoped TLS and SSH weak-key measurements reproduced in the incident exhibit.' },
    ],
    challenge: [
      { paper: 'drbg', why: 'The HMAC_DRBG instantiate and generate algorithms are the exact deterministic mechanism the exercise reproduces.' },
      { paper: 'entropy', why: 'The entropy-source distinction motivates declaring the toy candidate distribution instead of treating byte count as entropy.' },
      { paper: 'mining', why: 'The boot-time failure mode motivates the public machine identifiers and bounded early-boot candidate space.' },
    ],
  },
  labels: {
    clone: 'Clone the machine, clone every secret',
    fork: 'fork() safety',
    entropy: 'Starve the seed, enumerate the key',
    reseed: 'The reseed that was not',
    history: 'This already happened',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card)
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, {
    exhibitOrder: ['clone', 'fork', 'entropy', 'reseed', 'history', 'challenge'],
  })
}

