// The failed-source model, shown as a timeline. An attacker captured the DRBG state earlier and
// predicts along the top lane; the server runs along... the same lane, block for block.
// At the reseed event the two lanes either split (a proper reseed mixed in fresh entropy)
// or stay locked (a deliberately raw mechanism call added nothing). The public wrapper
// rejects that failed input without mutation; the bypass models a broken integration.

import { HmacDrbg, type DrbgState } from '../crypto/hmac_drbg'
import { bytesEqual, bytesToHex } from '../crypto/hex'
import { clear, consequenceStrip, el, groupHex, indicatorPair, notThis, randomBytes } from './dom'

const PRE = 2 // blocks generated before the reseed
const POST = 2 // blocks generated after the reseed
const BLK = 16

export function reseedPanel(): HTMLElement {
  const panel = el('section', { class: 'panel', id: 'reseed' }, [
    el('span', { class: 'panel-kicker' }, ['Chapter 4 · The reseed that wasn’t']),
    el('h2', {}, ['A counter reset by a failed source']),
    el('p', { class: 'panel-lede' }, [
      'An attacker snapshots a long-lived server’s DRBG state once. Choose a conformant reseed ' +
        'with fresh entropy, or a deliberately broken integration that bypasses the wrapper after ' +
        'its source fails. Only the raw teaching path resets the counter without fresh entropy.',
    ]),
  ])
  panel.append(
    consequenceStrip([['bypass after source failure', 'attacker keeps predicting; the counter still reads healthy']]),
  )

  const properBtn = el('button', { class: 'action', type: 'button' }, ['Simulate a proper reseed'])
  const noopBtn = el('button', { class: 'action', type: 'button' }, ['Simulate a failed-source raw reseed'])
  panel.append(el('div', { class: 'controls' }, [properBtn, noopBtn]))

  const timeline = el('div', { class: 'timeline', role: 'group', 'aria-label': 'Reseed timeline' }, [])
  panel.append(timeline)

  const health = el('div', { class: 'health' }, [])
  panel.append(health)

  const live = el('div', { role: 'status', 'aria-live': 'polite' }, [])
  panel.append(live)
  const verdictHost = el('div', {}, [])
  panel.append(verdictHost)

  function block(bytes: Uint8Array, tone?: 'hit' | 'miss'): HTMLElement {
    const cell = el('div', { class: 'blk' + (tone ? ' ' + tone : '') }, [
      el('code', {}, [groupHex(bytesToHex(bytes.subarray(0, 6))) + ' …']),
    ])
    if (tone) {
      cell.append(
        el('span', { class: 'blk-tag' }, [
          el('span', { 'aria-hidden': 'true' }, [tone === 'hit' ? '⚠ ' : '✓ ']),
          tone === 'hit' ? 'attacker predicted' : 'attacker lost track',
        ]),
      )
    }
    return cell
  }

  function reseedRule(label: boolean): HTMLElement {
    return el('div', { class: 'tl-rule' }, [label ? el('span', { class: 'tl-rule-tag' }, ['reseed']) : null])
  }

  function lane(labelText: string, cells: HTMLElement[], showRuleLabel: boolean): HTMLElement {
    const row = el('div', { class: 'tl-lane' }, [el('span', { class: 'tl-lane-label' }, [labelText])])
    const track = el('div', { class: 'tl-track' }, [])
    cells.forEach((c, i) => {
      if (i === PRE) track.append(reseedRule(showRuleLabel))
      track.append(c)
    })
    row.append(track)
    return row
  }

  function run(kind: 'proper' | 'noop'): void {
    clear(timeline)
    clear(health)
    clear(live)
    clear(verdictHost)

    // A long-lived server; the attacker captured this state earlier.
    const server = HmacDrbg.instantiate(randomBytes(32), randomBytes(16))
    server.generate(64)
    const captured: DrbgState = server.snapshot()

    const srv = HmacDrbg.fromSnapshot(captured)
    const atk = HmacDrbg.fromSnapshot(captured) // attacker replays from the captured state

    const srvCells: HTMLElement[] = []
    const atkCells: HTMLElement[] = []

    // Pre-reseed: the attacker already tracks the server perfectly.
    for (let i = 0; i < PRE; i++) {
      const s = srv.generate(BLK)
      const a = atk.generate(BLK)
      srvCells.push(block(s))
      atkCells.push(block(a, bytesEqual(a, s) ? 'hit' : 'miss'))
    }

    // Proper path: the wrapper accepts fresh, attacker-unknown entropy. Failed-source
    // path: the teaching exhibit deliberately bypasses that wrapper to show what the
    // underlying deterministic mechanism would do with an empty value.
    if (kind === 'proper') srv.reseed(randomBytes(32))
    else srv.reseedForFailedSourceModel(new Uint8Array(0))
    atk.reseedForFailedSourceModel(new Uint8Array(0))

    // The verdict below is read off THESE comparisons, not off which button was
    // pressed. If a "proper" reseed failed to change the state, or an empty
    // reseed somehow did, the panel would say so instead of reciting the
    // expected story.
    let postMatches = 0
    for (let i = 0; i < POST; i++) {
      const s = srv.generate(BLK)
      const a = atk.generate(BLK)
      const hit = bytesEqual(a, s)
      if (hit) postMatches++
      srvCells.push(block(s))
      atkCells.push(block(a, hit ? 'hit' : 'miss'))
    }

    timeline.append(
      lane('Server output', srvCells, true),
      lane('Attacker prediction', atkCells, false),
    )

    const stillPredictable = postMatches === POST
    const counter = srv.getReseedCounter()
    // "Healthy" is what a counter-watching monitor concludes, and that conclusion
    // is itself derived from the counter — the point being that the conclusion is
    // wrong whenever `stillPredictable` holds.
    const counterLooksFresh = counter <= POST + 1
    health.append(
      el('span', { class: 'health-icon', 'aria-hidden': 'true' }, ['🩺']),
      el('span', {}, [
        'Health monitor: reseed_counter = ',
        el('b', {}, [String(counter)]),
        ' (reset to 1 by the reseed, +1 per block since) — reads ',
        counterLooksFresh
          ? el('span', { class: 'flag-neutral' }, ['fresh / healthy'])
          : el('span', { class: 'flag-alarm' }, ['stale — reseed overdue']),
        '.',
      ]),
    )

    live.append(
      el('p', { class: 'result-line' }, [
        `After the reseed, ${postMatches} of ${POST} predicted blocks matched the server byte-for-byte — `,
        stillPredictable
          ? el('span', { class: 'flag-alarm' }, ['STILL MATCHES'])
          : el('span', { class: 'flag-neutral' }, ['DIVERGES']),
        stillPredictable
          ? ' — nothing unpredictable went in, so replaying the raw mechanism call keeps tracking the server.'
          : ' — fresh entropy entered the state the attacker never saw.',
      ]),
      indicatorPair(
        kind === 'proper'
          ? {
              label: 'Cryptographic result',
              icon: '✓',
              value: 'Conformant wrapper accepted fresh entropy',
              note: 'The 256-bit wrapper accepted 32 fresh bytes, ran the HMAC_DRBG reseed mechanism and reset the counter.',
            }
          : {
              label: 'Mechanism result',
              icon: '!',
              value: 'Raw teaching path executed',
              note: 'A conformant reseed request would reject this empty source result before changing state. This explicit bypass exists only to model a broken integration.',
            },
        stillPredictable
          ? {
              state: 'collapsed',
              label: 'Security verdict',
              icon: '✗',
              value: 'STILL PREDICTABLE',
              note: 'The raw mechanism still stirs (K, V) deterministically, so the attacker replays it. The counter says healthy only because the failed-source integration bypassed the wrapper.',
            }
          : {
              state: 'intact',
              label: 'Security verdict',
              icon: '✓',
              value: 'PREDICTION RESISTANCE RESTORED',
              note: 'Fresh, attacker-unknown entropy entered the state. The old snapshot no longer predicts the output.',
            },
      ),
    )
  }

  properBtn.addEventListener('click', () => run('proper'))
  noopBtn.addEventListener('click', () => run('noop'))

  panel.append(
    notThis(
      'What this isn’t: a claim that SP 800-90A accepts an empty reseed. The public wrapper rejects ' +
        'it without changing state. The raw path above models a source/integration failure that crossed that boundary anyway.',
    ),
  )
  return panel
}
