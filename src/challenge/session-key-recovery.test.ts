import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { bytesToHex } from '../crypto/hex'
import {
  bootMaterial,
  publicNonceFromSeed,
  seedFromMaterial,
  sessionKeyFromSeed,
} from '../entropy/boot'
import {
  CHALLENGE_KEY_BYTES,
  CHALLENGE_QUERY_BUDGET,
  CHALLENGE_SPACE,
  CHALLENGE_UNKNOWN_BITS,
  createSessionKeyRecoveryChallenge,
  type SessionKeyRecoveryPlatform,
} from './session-key-recovery'

const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/oracle-fixtures.json', import.meta.url), 'utf8'),
) as {
  mac_hex: string
  base_time_sec: number
  unknown_bits: number
  secret_index: number
  public_nonce_hex: string
  session_key_hex: string
}

const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g)!.map((byte) => Number.parseInt(byte, 16)))

function platform(overrides: Partial<{ mac: Uint8Array; baseTimeSec: number; secretIndex: number }> = {}): SessionKeyRecoveryPlatform {
  return {
    mac: () => overrides.mac ?? fromHex(fixture.mac_hex),
    baseTimeSec: () => overrides.baseTimeSec ?? fixture.base_time_sec,
    secretIndex: () => overrides.secretIndex ?? fixture.secret_index,
  }
}

describe('Entropy Collapse session-key-recovery Challenge contract', () => {
  it('pins the declared 12-bit model, key width and one-query budget', () => {
    expect(CHALLENGE_UNKNOWN_BITS).toBe(12)
    expect(CHALLENGE_SPACE).toBe(4096)
    expect(CHALLENGE_KEY_BYTES).toBe(32)
    expect(CHALLENGE_QUERY_BUDGET).toBe(1)
    expect(1 / CHALLENGE_SPACE).toBeCloseTo(1 / 4096, 16)
  })

  it('reproduces the independently checked browser/Python fixture', async () => {
    const model = {
      mac: fromHex(fixture.mac_hex),
      baseTimeSec: fixture.base_time_sec,
      unknownBits: fixture.unknown_bits,
    }
    const seed = seedFromMaterial(bootMaterial(model, fixture.secret_index))
    expect(bytesToHex(publicNonceFromSeed(seed))).toBe(fixture.public_nonce_hex)
    expect(bytesToHex(sessionKeyFromSeed(seed))).toBe(fixture.session_key_hex)

    const info = await createSessionKeyRecoveryChallenge(platform()).oracles.info(undefined) as {
      public_nonce: Uint8Array
    }
    expect(bytesToHex(info.public_nonce)).toBe(fixture.public_nonce_hex)
  })

  it('wins only for the exact key after the matching candidate is confirmed', async () => {
    const key = fromHex(fixture.session_key_hex)
    const game = createSessionKeyRecoveryChallenge(platform())
    expect(bytesToHex(await game.oracles.confirm(fixture.secret_index) as Uint8Array)).toBe(fixture.public_nonce_hex)
    const win = await game.finish(game.parseResult(key))
    expect(win.won).toBe(true)
    expect(win.record).toMatchObject({ exact_session_key: true, confirmed_candidate: true })

    const unconfirmed = createSessionKeyRecoveryChallenge(platform())
    const unconfirmedOutcome = await unconfirmed.finish(unconfirmed.parseResult(key))
    expect(unconfirmedOutcome.won).toBe(false)
    expect(unconfirmedOutcome.record).toMatchObject({ exact_session_key: true, confirmed_candidate: false })

    const wrongConfirmation = createSessionKeyRecoveryChallenge(platform())
    await wrongConfirmation.oracles.confirm(fixture.secret_index - 1)
    const wrongConfirmationOutcome = await wrongConfirmation.finish(wrongConfirmation.parseResult(key))
    expect(wrongConfirmationOutcome.won).toBe(false)
    expect(wrongConfirmationOutcome.record).toMatchObject({
      exact_session_key: true,
      confirmed_candidate: false,
    })
  })

  it('rejects a wrong key and malformed results with their actual cause', async () => {
    const game = createSessionKeyRecoveryChallenge(platform())
    await game.oracles.confirm(0)
    const outcome = await game.finish(game.parseResult(new Uint8Array(32)))
    expect(outcome.won).toBe(false)
    expect(outcome.record).toMatchObject({ exact_session_key: false, confirmed_candidate: false })

    const lastByteWrong = fromHex(fixture.session_key_hex)
    lastByteWrong[lastByteWrong.length - 1] ^= 1
    const lastByteGame = createSessionKeyRecoveryChallenge(platform())
    await lastByteGame.oracles.confirm(fixture.secret_index)
    expect((await lastByteGame.finish(lastByteGame.parseResult(lastByteWrong))).won).toBe(false)

    const malformed = createSessionKeyRecoveryChallenge(platform())
    expect(() => malformed.parseResult('00'.repeat(32))).toThrow(/byte array/)
    expect(() => malformed.parseResult(new Uint8Array(31))).toThrow(/exactly 32 bytes/)
    expect(() => malformed.parseResult(new Uint8Array(33))).toThrow(/exactly 32 bytes/)
    await expect(createSessionKeyRecoveryChallenge(platform()).oracles.confirm(1.5)).rejects.toThrow(/integer/)
    await expect(createSessionKeyRecoveryChallenge(platform()).oracles.confirm(-1)).rejects.toThrow(/0 through 4095/)
    await expect(createSessionKeyRecoveryChallenge(platform()).oracles.confirm(4096)).rejects.toThrow(/0 through 4095/)
  })

  it('enforces one confirmation call and ends the game on an over-budget query', async () => {
    const game = createSessionKeyRecoveryChallenge(platform())
    await game.oracles.confirm(fixture.secret_index)
    await expect(game.oracles.confirm(fixture.secret_index)).rejects.toThrow(/Over budget.*1 oracle call.*confirm/s)
    await expect(game.finish(fromHex(fixture.session_key_hex))).rejects.toThrow(/ended/)
  })

  it('rejects invalid platform samples before exposing an oracle', () => {
    expect(() => createSessionKeyRecoveryChallenge(platform({ mac: new Uint8Array(5) }))).toThrow(/six bytes/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ baseTimeSec: -1 }))).toThrow(/timestamp/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ baseTimeSec: 0xffff_ffff }))).toThrow(/timestamp/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ secretIndex: -1 }))).toThrow(/candidate index/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ secretIndex: 4096 }))).toThrow(/candidate index/)
  })
})
