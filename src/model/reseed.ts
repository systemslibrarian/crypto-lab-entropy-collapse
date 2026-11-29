// The failed-source model: a long-lived generator, a raw mechanism call that adds no
// fresh entropy, and a reseed counter that resets while output stays predictable.
//
// Subtlety this teaches precisely: the raw HMAC_DRBG mechanism still stirs (K, V)
// deterministically and resets reseed_counter to 1 when given an empty input. The lab's
// conformant wrapper rejects that input before mutation; this explicit bypass models a
// broken source/integration that called the mechanism anyway. An attacker who knew the
// earlier state replays the same deterministic stir and keeps predicting every output.

import { HmacDrbg, type DrbgState } from '../crypto/hmac_drbg'
import { bytesEqual } from '../crypto/hex'

export interface ReseedOutcome {
  /** The generator's real output after the (attempted) reseed and some generates. */
  readonly actual: Uint8Array
  /** What an attacker who captured the earlier state predicts, knowing no fresh entropy. */
  readonly attackerPredicted: Uint8Array
  /** True when the attacker's prediction matches — i.e. the reseed protected nothing. */
  readonly predictable: boolean
  /** The reseed counter a health monitor would read afterward. */
  readonly reseedCounter: number
}

function runFrom(
  state: DrbgState,
  reseedEntropy: Uint8Array | null,
  generates: number,
  bytes: number,
  failedSourceModel = false,
): { out: Uint8Array; counter: number } {
  const drbg = HmacDrbg.fromSnapshot(state)
  if (reseedEntropy !== null) {
    if (failedSourceModel) drbg.reseedForFailedSourceModel(reseedEntropy)
    else drbg.reseed(reseedEntropy)
  }
  let out: Uint8Array = new Uint8Array(0)
  for (let i = 0; i < generates; i++) out = drbg.generate(bytes)
  return { out, counter: drbg.getReseedCounter() }
}

/**
 * A proper reseed injects fresh, attacker-unknown entropy. The attacker, replaying from
 * the captured state with no such entropy, predicts wrongly: predictable === false.
 */
export function afterProperReseed(
  capturedState: DrbgState,
  freshEntropy: Uint8Array,
  generates = 1,
  bytes = 32,
): ReseedOutcome {
  const victim = runFrom(capturedState, freshEntropy, generates, bytes)
  const attacker = runFrom(capturedState, null, generates, bytes) // attacker guesses "no reseed"
  return {
    actual: victim.out,
    attackerPredicted: attacker.out,
    predictable: bytesEqual(victim.out, attacker.out),
    reseedCounter: victim.counter,
  }
}

/**
 * The raw failed-source model passes an EMPTY entropy input below the public wrapper.
 * The mechanism still stirs and resets the counter, but the stir is deterministic —
 * the attacker replays it and keeps predicting: predictable === true.
 */
export function afterFailedSourceReseed(
  capturedState: DrbgState,
  generates = 1,
  bytes = 32,
): ReseedOutcome {
  const empty = new Uint8Array(0)
  const victim = runFrom(capturedState, empty, generates, bytes, true)
  const attacker = runFrom(capturedState, empty, generates, bytes, true)
  return {
    actual: victim.out,
    attackerPredicted: attacker.out,
    predictable: bytesEqual(victim.out, attacker.out),
    reseedCounter: victim.counter,
  }
}
