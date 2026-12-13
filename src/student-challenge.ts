import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import starter from '../python/starters/recover.py?raw'
import solution from '../python/solutions/seed_search.py?raw'
import {
  CHALLENGE_SPACE,
  createSessionKeyRecoveryChallenge,
} from './challenge/session-key-recovery'
import { withReading } from './reading'

export const PYTHON_STARTER = starter
export const PYTHON_SEED_SEARCH = solution

const exercise: StudentExercise<Uint8Array> = {
  id: 'entropy-collapse-session-key-recovery',
  label: 'Recover the next session key',
  description:
    'Enumerate the declared boot-seed candidates, identify the one that emitted the public nonce, and return the next 32 output bytes.',
  inputHint:
    'Return exactly 32 bytes: the session key emitted immediately after the disclosed 16-byte public nonce.',
  apiHint:
    'def recover(oracle) calls info() for the public machine data and nonce; it may call confirm(index) once, then returns exactly 32 bytes.',
  metric: {
    kind: 'recovery',
    explanation:
      `Recovery success is the fraction of fresh machines whose next session key is returned exactly after the matching seed candidate is confirmed. The hidden candidate is uniform over ${CHALLENGE_SPACE.toLocaleString('en-US')} values, so its blind baseline is 1/${CHALLENGE_SPACE.toLocaleString('en-US')}; a blind 32-byte key succeeds with probability 2^-256. Exhaustive search should recover every declared trial.`,
  },
  card: withReading('challenge', {
    construction:
      'The lab’s existing SHA-256 and HMAC_DRBG process a seed derived from a public MAC address, a public boot-window start and one uniformly sampled hidden candidate in a twelve-bit teaching space.',
    game:
      'Reproduce the public nonce under each candidate, confirm the matching index once, and return the next 32-byte session key.',
    budget:
      'Two public info calls and one counted confirm call. Local computation across all 4,096 declared candidates is unrestricted.',
    predict:
      'The reference search predicts exact recovery on every trial. A blind candidate has probability 1/4,096; a blind key has probability 2^-256.',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array(32); }',
  python: {
    starter,
    apiHint: 'def recover(oracle) -> bytes returns exactly 32 bytes in generation order.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(32); }',
    pythonSource: solution,
    title: 'Enumerate the declared boot candidates',
    prediction: 'The public nonce selects one candidate; the same reconstructed HMAC_DRBG then emits the exact next key.',
    explanation:
      'The solution independently implements the declared boot-material encoding and HMAC_DRBG mechanism, searches the complete bounded candidate space, and spends its one oracle call on the matching index. This illustrates an intentionally starved teaching source, not a weakness in HMAC_DRBG or a claim about a well-seeded deployment.',
  },
  createGame: () => createSessionKeyRecoveryChallenge(),
}

export function mountEntropyCollapseChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace')
  panel.setAttribute('aria-label', 'Challenge')
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover the next session key from a public nonce and a deliberately small boot-seed space.',
    intro:
      'The generator is behaving correctly, but its starting uncertainty has been deliberately starved. Your program searches the declared possibilities and measures whether it recovers the fresh machine’s next secret exactly. The result isolates the seed-provenance failure without treating deterministic generation itself as a flaw.',
    rules:
      'Each trial samples a fresh public locally administered MAC address, public boot-window start and uniform hidden candidate in a twelve-bit space. info() exposes those public values, the public nonce, key width and query budget. confirm(index) accepts one integer from 0 through 4,095 and returns that candidate’s authoritative nonce. A win requires the exact 32-byte next session key and confirmation of the candidate that emitted the observed nonce. Invalid calls, malformed returns, exceptions and timeouts fail closed.',
    runtimeHint:
      'Every trial receives a fresh Python namespace, machine data and hidden candidate. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains the public machine values, public nonce and candidate confirmation. It never reveals the sampled index or session key unless your program derives them.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict the candidate-index and blind-key baselines.',
        'Reproduce the declared boot-material encoding and generator mechanism.',
        'Search for the candidate that emits the public nonce, then confirm it once.',
        'Keep the conclusion scoped to this deliberately bounded source model.',
      ],
      handIn:
        'Submit your Python program, completed run identifier, successes and Wilson interval, plus one sentence naming the source assumption that makes enumeration feasible.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'entropy-collapse-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'entropy-collapse-session-key-recovery.json',
  })
}
