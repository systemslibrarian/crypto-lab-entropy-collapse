import {
  createBudgetedGame,
  readBytes,
  type KitLogEntry,
  type StudentGame,
} from 'crypto-lab-hidden-bit/experiments'

import { bytesEqual } from '../crypto/hex'
import {
  bootMaterial,
  candidateNonce,
  publicNonceFromSeed,
  seedFromMaterial,
  sessionKeyFromSeed,
  type BootModel,
} from '../entropy/boot'

export const CHALLENGE_UNKNOWN_BITS = 12
export const CHALLENGE_SPACE = 2 ** CHALLENGE_UNKNOWN_BITS
export const CHALLENGE_QUERY_BUDGET = 1
export const CHALLENGE_KEY_BYTES = 32
export const CHALLENGE_PUBLIC_LIMIT = 2

/** The explanation of each result. python/oracle.py repeats them word for word. */
export const CHALLENGE_DETAILS = {
  won: 'Your 32 bytes are the session key of this game, and you confirmed the candidate index that printed the public nonce.',
  unconfirmed: 'Your 32 bytes are the right session key, but your program did not call oracle.confirm with the matching candidate index in this game.',
  wrongKey: 'Your 32 bytes are not the session key of this game. The session key is the next 32 bytes that the generator makes after the public nonce.',
} as const

export interface SessionKeyRecoveryPlatform {
  mac(): Uint8Array
  baseTimeSec(): number
  secretIndex(): number
}

function randomBelow(limit: number): number {
  const ceiling = Math.floor(0x1_0000_0000 / limit) * limit
  const draw = new Uint32Array(1)
  do crypto.getRandomValues(draw)
  while (draw[0] >= ceiling)
  return draw[0] % limit
}

/** Every game draws its public machine values and its hidden index here, with crypto.getRandomValues. */
export const webPlatform: SessionKeyRecoveryPlatform = {
  mac: () => {
    const mac = new Uint8Array(6)
    crypto.getRandomValues(mac)
    mac[0] = (mac[0] & 0xfe) | 0x02
    return mac
  },
  baseTimeSec: () => Math.floor(Date.now() / 1000) - randomBelow(86_400),
  secretIndex: () => randomBelow(CHALLENGE_SPACE),
}

function parseIndex(raw: unknown, where: string): number {
  if (typeof raw !== 'number' || !Number.isInteger(raw)) {
    throw new TypeError(`${where}: candidate index must be an integer.`)
  }
  if (raw < 0 || raw >= CHALLENGE_SPACE) {
    throw new RangeError(`${where}: candidate index must be from 0 through ${CHALLENGE_SPACE - 1}.`)
  }
  return raw
}

function confirmedByOracle(
  log: readonly KitLogEntry[],
  secretIndex: number,
  observedNonce: Uint8Array,
): boolean {
  return log.some((entry) => entry.method === 'confirm'
    && entry.input === secretIndex
    && entry.output instanceof Uint8Array
    && bytesEqual(entry.output, observedNonce))
}

/** A fresh low-entropy boot game. The existing boot model and HMAC_DRBG remain
 * authoritative: only the model's candidate index is hidden from the student. */
export function createSessionKeyRecoveryChallenge(
  platform: SessionKeyRecoveryPlatform = webPlatform,
): StudentGame<Uint8Array> {
  const mac = platform.mac()
  const baseTimeSec = platform.baseTimeSec()
  const secretIndex = platform.secretIndex()
  if (mac.length !== 6) throw new Error('Recovery platform returned a MAC address that is not six bytes.')
  if (!Number.isSafeInteger(baseTimeSec) || baseTimeSec < 0 || baseTimeSec > 0xffff_ffff - 1) {
    throw new Error('Recovery platform returned an invalid boot-window timestamp.')
  }
  if (!Number.isInteger(secretIndex) || secretIndex < 0 || secretIndex >= CHALLENGE_SPACE) {
    throw new Error('Recovery platform returned an invalid secret candidate index.')
  }

  const model: BootModel = { mac: mac.slice(), baseTimeSec, unknownBits: CHALLENGE_UNKNOWN_BITS }
  const seed = seedFromMaterial(bootMaterial(model, secretIndex))
  const observedNonce = publicNonceFromSeed(seed)
  const expectedKey = sessionKeyFromSeed(seed)

  return createBudgetedGame({
    budget: CHALLENGE_QUERY_BUDGET,
    publicLimit: CHALLENGE_PUBLIC_LIMIT,
    methods: {
      info: {
        counted: false,
        run: () => ({
          mac: mac.slice(),
          base_time_sec: baseTimeSec,
          unknown_bits: CHALLENGE_UNKNOWN_BITS,
          public_nonce: observedNonce.slice(),
          key_bytes: CHALLENGE_KEY_BYTES,
          query_budget: CHALLENGE_QUERY_BUDGET,
        }),
      },
      confirm: {
        counted: true,
        run: (raw) => {
          const candidate = parseIndex(raw, 'oracle.confirm(index)')
          const candidateSeed = seedFromMaterial(bootMaterial(model, candidate))
          return candidateNonce(candidateSeed).slice()
        },
      },
    },
    parseResult(raw) {
      return readBytes(raw, 'recover(oracle)', { exact: CHALLENGE_KEY_BYTES })
    },
    judge(answer, log) {
      const exactKey = bytesEqual(answer, expectedKey)
      const confirmedCandidate = confirmedByOracle(log, secretIndex, observedNonce)
      const won = exactKey && confirmedCandidate
      return {
        won,
        title: won ? 'Session key recovered' : 'Session key rejected',
        detail: won
          ? CHALLENGE_DETAILS.won
          : exactKey
            ? CHALLENGE_DETAILS.unconfirmed
            : CHALLENGE_DETAILS.wrongKey,
        record: {
          exact_session_key: exactKey,
          confirmed_candidate: confirmedCandidate,
          candidate_space: CHALLENGE_SPACE,
          key_bytes: CHALLENGE_KEY_BYTES,
          query_budget: CHALLENGE_QUERY_BUDGET,
        },
      }
    },
  })
}
