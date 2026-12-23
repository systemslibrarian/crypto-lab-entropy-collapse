import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import starter from '../python/starters/recover.py?raw'
import solution from '../python/solutions/seed_search.py?raw'
import {
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_BUDGET,
  CHALLENGE_SPACE,
  createSessionKeyRecoveryChallenge,
} from './challenge/session-key-recovery'
import { withReading } from './reading'

export const PYTHON_STARTER = starter
export const PYTHON_SEED_SEARCH = solution

const SPACE = CHALLENGE_SPACE.toLocaleString('en-US')
const times = (count: number): string => (count === 1 ? 'once' : `${count} times`)

const exercise: StudentExercise<Uint8Array> = {
  id: 'entropy-collapse-session-key-recovery',
  label: 'Recover the next session key',
  description:
    'Try every possible seed, find the one whose generator prints the public nonce, and return the next 32 bytes that this generator makes.',
  inputHint:
    'Return exactly 32 bytes: the session key that the generator makes right after the 16-byte public nonce.',
  apiHint:
    'recover(oracle) calls oracle.info() for the public values, must call oracle.confirm(index) once with the right index, and returns 32 bytes.',
  metric: {
    kind: 'recovery',
    explanation:
      `Success rate = the share of games in which your program returned the exact session key and confirmed the right candidate index. The hidden index has ${SPACE} equally likely values, so a program that confirms one random index wins with a chance of 1/${SPACE}, and a program that guesses the 32 bytes wins with a chance of 2^-256. A search of all ${SPACE} candidates wins every game.`,
  },
  card: withReading('challenge', {
    construction:
      'This lab’s boot model and its real HMAC_DRBG with SHA-256. The seed is SHA-256 of MAC ‖ boot time ‖ PID. The MAC address and the start of the boot window are public. Only 12 bits are unknown: 11 bits of the PID and 1 bit of the boot time.',
    game:
      'Find the candidate whose generator prints the public nonce, confirm its index once, and return the 32-byte session key that the generator makes next.',
    budget:
      `oracle.info() at most ${CHALLENGE_PUBLIC_LIMIT} times and oracle.confirm(index) ${times(CHALLENGE_QUERY_BUDGET)} in each game. Your program may compute as much as it likes on its own, within 4 seconds per game.`,
    predict:
      `How many of 10 games will a search of all ${SPACE} candidates win? How many will a program win that confirms one random index? What would change with the 32-byte CSPRNG seed at the left end of the slider in Chapter 3, “Starve the seed, enumerate the key”?`,
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array(32); }',
  python: {
    starter,
    apiHint: 'def recover(oracle) -> bytes returns exactly 32 bytes: the session key.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(32); }',
    pythonSource: solution,
    title: `Search all ${SPACE} boot candidates`,
    prediction:
      'Only the right seed prints the public nonce, so the search finds it in every game. The same generator then makes the exact session key: 10 wins in 10 games.',
    explanation:
      `HMAC_DRBG is deterministic: the same seed always gives the same output. Here the seed has only ${SPACE} possible values, so a program can try them all in less than a second and keep the one that prints the public nonce. The fix is a better seed, not a different generator: with a 32-byte seed from the browser’s cryptographic random generator (the CSPRNG at the left end of the slider in Chapter 3) there are 2^256 possible seeds, and this search could never finish in practice. The attack shows a starved seed in this lab’s model. It is not a weakness of HMAC_DRBG.`,
  },
  createGame: () => createSessionKeyRecoveryChallenge(),
}

/** The shared quick reference speaks of encrypt() and forgeries. This game has info() and confirm(index). */
export const QUICK_REFERENCE = {
  entry: 'Your entry point is <code>def recover(oracle) -&gt; bytes:</code>. It returns the 32-byte session key as <code>bytes</code> (a list of 32 numbers from 0 to 255 also works).',
  calls: 'Call the oracle like a normal function: <code>public = oracle.info()</code> gives a dictionary, and <code>nonce = oracle.confirm(index)</code> gives 16 bytes. An <code>async def recover</code> must <code>await</code> each call.',
} as const

function correctQuickReference(panel: HTMLElement): void {
  for (const item of panel.querySelectorAll('#student-python-reference li')) {
    const text = item.textContent ?? ''
    if (text.startsWith('Follow the starter')) item.innerHTML = QUICK_REFERENCE.entry
    else if (text.startsWith('Synchronous functions')) item.innerHTML = QUICK_REFERENCE.calls
    else if (text.startsWith('Return shapes')) item.remove()
  }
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
    goal: `Find the next session key of a machine whose boot seed has only ${SPACE} possible values.`,
    intro:
      'A machine starts its HMAC_DRBG generator from a seed made of its MAC address, its boot time and its process ID (PID). The generator works correctly, but only 12 bits of this seed are unknown. The machine prints 16 bytes as a public nonce and then makes a 32-byte session key that it keeps secret. Your program finds that key, and the page measures how often it succeeds.',
    rules:
      'Every game makes a new machine: a new random MAC address, a new boot window and a new hidden candidate index from 0 to 4,095. oracle.info() returns the public values mac, base_time_sec, unknown_bits, public_nonce, key_bytes and query_budget. Candidate index i means PID = i % 2048 and boot time = base_time_sec + i // 2048. The seed is SHA-256 of the 12 bytes MAC (6 bytes) ‖ boot time (4 bytes, big-endian) ‖ PID (2 bytes, big-endian), and HMAC_DRBG starts from this seed alone. oracle.confirm(index) returns the 16-byte nonce of one candidate, and you may call it once. You win when you return the exact 32-byte session key and you called oracle.confirm with the right index. A wrong call, a wrong return value, an error or more than 4 seconds ends the game as an error, never as a win.',
    runtimeHint:
      'Every game starts your program again, with new machine values and a new hidden index. Python runs in a separate sandbox. A game that takes more than 4 seconds is stopped, and the next Run starts Python again.',
    traceHint:
      'The record shows each oracle call: the public values from info(), and the index and nonce of your confirm call. It does not show the hidden index or the session key.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Before you run anything, predict the success rate of a search of all ${SPACE} candidates and of a program that confirms one random index.`,
        'Run the starter once with Step one and read what oracle.info() returns.',
        'Write the search: compute the nonce of every candidate and keep the one that equals the public nonce.',
        'Confirm that index once, return its key, and run 10 games.',
        'Discuss: how many unknown bits would make this search too slow, and why does the 32-byte CSPRNG seed stop it?',
      ],
      handIn:
        'Hand in your Python program, the exported experiment JSON, and one sentence that says why 12 unknown bits make the search possible.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'entropy-collapse-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'entropy-collapse-session-key-recovery.json',
    onMount: correctQuickReference,
  })
}
