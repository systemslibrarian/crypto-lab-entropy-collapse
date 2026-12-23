import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { bytesEqual, bytesToHex } from '../crypto/hex'
import {
  bootMaterial,
  candidateNonce,
  publicNonceFromSeed,
  seedFromMaterial,
  sessionKeyFromSeed,
} from '../entropy/boot'
import {
  CHALLENGE_DETAILS,
  CHALLENGE_KEY_BYTES,
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_BUDGET,
  CHALLENGE_SPACE,
  CHALLENGE_UNKNOWN_BITS,
  createSessionKeyRecoveryChallenge,
  webPlatform,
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
    expect(CHALLENGE_PUBLIC_LIMIT).toBe(2)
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

  it('info discloses exactly the public machine values and nothing secret', async () => {
    const game = createSessionKeyRecoveryChallenge(platform())
    const info = await game.oracles.info([]) as Record<string, unknown>
    expect(Object.keys(info).sort()).toEqual(
      ['base_time_sec', 'key_bytes', 'mac', 'public_nonce', 'query_budget', 'unknown_bits'],
    )
    expect(bytesToHex(info.mac as Uint8Array)).toBe(fixture.mac_hex)
    expect(info.base_time_sec).toBe(fixture.base_time_sec)
    expect(info.unknown_bits).toBe(12)
    expect(bytesToHex(info.public_nonce as Uint8Array)).toBe(fixture.public_nonce_hex)
    expect(info.key_bytes).toBe(32)
    expect(info.query_budget).toBe(1)
    const shown = JSON.stringify(info, (_key, value: unknown) => value instanceof Uint8Array ? bytesToHex(value) : value)
    expect(shown).not.toContain(fixture.session_key_hex)
    expect(Object.values(info)).not.toContain(fixture.secret_index)
  })

  it('allows two public info calls and ends the game on a third', async () => {
    const game = createSessionKeyRecoveryChallenge(platform())
    await game.oracles.info([])
    await game.oracles.info([])
    await expect(game.oracles.info([])).rejects.toThrow(/at most 2 calls to its public helper oracles/)
    await expect(game.oracles.confirm(fixture.secret_index)).rejects.toThrow(/ended/)
    await expect(game.finish(fromHex(fixture.session_key_hex))).rejects.toThrow(/ended/)
  })

  it('confirm returns the nonce of the named candidate, not the hidden one', async () => {
    const model = { mac: fromHex(fixture.mac_hex), baseTimeSec: fixture.base_time_sec, unknownBits: 12 }
    for (const index of [0, fixture.secret_index - 1, 2048, 4095]) {
      const game = createSessionKeyRecoveryChallenge(platform())
      const nonce = await game.oracles.confirm(index) as Uint8Array
      expect(bytesToHex(nonce)).toBe(bytesToHex(publicNonceFromSeed(seedFromMaterial(bootMaterial(model, index)))))
      expect(bytesToHex(nonce)).not.toBe(fixture.public_nonce_hex)
    }
  })

  it('explains the first failed condition of each result in plain words', async () => {
    const key = fromHex(fixture.session_key_hex)
    const cases: Array<[number | undefined, Uint8Array, boolean, string]> = [
      [fixture.secret_index, key, true, CHALLENGE_DETAILS.won],
      [undefined, key, false, CHALLENGE_DETAILS.unconfirmed],
      [0, key, false, CHALLENGE_DETAILS.unconfirmed],
      [fixture.secret_index, new Uint8Array(32), false, CHALLENGE_DETAILS.wrongKey],
      [0, new Uint8Array(32), false, CHALLENGE_DETAILS.wrongKey],
    ]
    for (const [confirmed, answer, won, detail] of cases) {
      const game = createSessionKeyRecoveryChallenge(platform())
      if (confirmed !== undefined) await game.oracles.confirm(confirmed)
      const outcome = await game.finish(game.parseResult(answer))
      expect(outcome.won).toBe(won)
      expect(outcome.title).toBe(won ? 'Session key recovered' : 'Session key rejected')
      expect(outcome.detail).toBe(detail)
    }
    expect(CHALLENGE_DETAILS.unconfirmed).toContain('oracle.confirm')
  })

  it('draws fresh machine values and a uniform hidden index for every game', async () => {
    const indices = Array.from({ length: 4000 }, () => webPlatform.secretIndex())
    expect(indices.every((index) => Number.isInteger(index) && index >= 0 && index < CHALLENGE_SPACE)).toBe(true)
    expect(new Set(indices).size).toBeGreaterThan(2000)
    const upperHalf = indices.filter((index) => index >= CHALLENGE_SPACE / 2).length
    expect(upperHalf).toBeGreaterThan(1700)
    expect(upperHalf).toBeLessThan(2300)

    const macs = Array.from({ length: 200 }, () => webPlatform.mac())
    expect(macs.every((mac) => mac.length === 6 && (mac[0] & 0x03) === 0x02)).toBe(true)
    expect(new Set(macs.map(bytesToHex)).size).toBe(200)

    const now = Math.floor(Date.now() / 1000)
    const times = Array.from({ length: 200 }, () => webPlatform.baseTimeSec())
    expect(times.every((time) => time <= now + 1 && time >= now - 86_400)).toBe(true)
    expect(new Set(times).size).toBeGreaterThan(150)

    const first = await createSessionKeyRecoveryChallenge().oracles.info([]) as { mac: Uint8Array; public_nonce: Uint8Array }
    const second = await createSessionKeyRecoveryChallenge().oracles.info([]) as { mac: Uint8Array; public_nonce: Uint8Array }
    expect(bytesToHex(first.mac)).not.toBe(bytesToHex(second.mac))
    expect(bytesToHex(first.public_nonce)).not.toBe(bytesToHex(second.public_nonce))
  })

  it('a default game is won by a full search of its 4,096 candidates', async () => {
    const game = createSessionKeyRecoveryChallenge()
    const info = await game.oracles.info([]) as { mac: Uint8Array; base_time_sec: number; public_nonce: Uint8Array }
    const model = { mac: info.mac, baseTimeSec: info.base_time_sec, unknownBits: CHALLENGE_UNKNOWN_BITS }
    let found = -1
    for (let index = 0; index < CHALLENGE_SPACE && found < 0; index += 1) {
      if (bytesEqual(candidateNonce(seedFromMaterial(bootMaterial(model, index))), info.public_nonce)) found = index
    }
    expect(found).toBeGreaterThanOrEqual(0)
    await game.oracles.confirm(found)
    const outcome = await game.finish(game.parseResult(sessionKeyFromSeed(seedFromMaterial(bootMaterial(model, found)))))
    expect(outcome.won).toBe(true)
  })

  it('rejects invalid platform samples before exposing an oracle', () => {
    expect(() => createSessionKeyRecoveryChallenge(platform({ mac: new Uint8Array(5) }))).toThrow(/six bytes/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ baseTimeSec: -1 }))).toThrow(/timestamp/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ baseTimeSec: 0xffff_ffff }))).toThrow(/timestamp/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ secretIndex: -1 }))).toThrow(/candidate index/)
    expect(() => createSessionKeyRecoveryChallenge(platform({ secretIndex: 4096 }))).toThrow(/candidate index/)
  })
})
