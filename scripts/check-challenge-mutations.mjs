/** Tier A Challenge mutations. Every mutant builds, changes the production
 * artifact, fails its named owner, and is restored in an isolated copy. */
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const temporary = mkdtempSync(join(tmpdir(), 'entropy-collapse-challenge-mutations-'))
const sourceFile = 'src/challenge/session-key-recovery.ts'
const testFile = 'src/challenge/session-key-recovery.test.ts'
const original = readFileSync(join(root, sourceFile), 'utf8')

const owners = {
  'oracle confirmation omitted from win': 'wins only for the exact key after the matching candidate is confirmed',
  'wrong key marked exact': 'rejects a wrong key and malformed results with their actual cause',
  'wrong candidate accepted as confirmed': 'wins only for the exact key after the matching candidate is confirmed',
  'last key byte ignored': 'rejects a wrong key and malformed results with their actual cause',
  'second confirmation query allowed': 'enforces one confirmation call and ends the game on an over-budget query',
  'thirty-one-byte result accepted': 'rejects a wrong key and malformed results with their actual cause',
  'candidate 4096 accepted': 'rejects a wrong key and malformed results with their actual cause',
  'five-byte MAC platform accepted': 'rejects invalid platform samples before exposing an oracle',
  'candidate 4096 platform sample accepted': 'rejects invalid platform samples before exposing an oracle',
  'hidden index fixed at zero': 'draws fresh machine values and a uniform hidden index for every game',
  'hidden index drawn from half the space': 'draws fresh machine values and a uniform hidden index for every game',
  'MAC address not drawn fresh': 'draws fresh machine values and a uniform hidden index for every game',
  'MAC address not locally administered': 'draws fresh machine values and a uniform hidden index for every game',
  'boot window not drawn fresh': 'draws fresh machine values and a uniform hidden index for every game',
  'third info call allowed': 'allows two public info calls and ends the game on a third',
  'info reveals the hidden index': 'info discloses exactly the public machine values and nothing secret',
  'info reports a wrong unknown-bit count': 'info discloses exactly the public machine values and nothing secret',
  'confirm returns the hidden nonce for any index': 'confirm returns the nonce of the named candidate, not the hidden one',
  'unconfirmed key explained as a wrong key': 'explains the first failed condition of each result in plain words',
}

const mutations = [
  ['oracle confirmation omitted from win', 'const won = exactKey && confirmedCandidate', 'const won = exactKey'],
  ['wrong key marked exact', 'const exactKey = bytesEqual(answer, expectedKey)', 'const exactKey = bytesEqual(answer, expectedKey) || true'],
  ['wrong candidate accepted as confirmed', '&& entry.input === secretIndex', '&& entry.input === secretIndex - 1'],
  ['last key byte ignored', 'const exactKey = bytesEqual(answer, expectedKey)', 'const exactKey = bytesEqual(answer.subarray(0, 31), expectedKey.subarray(0, 31))'],
  ['second confirmation query allowed', 'export const CHALLENGE_QUERY_BUDGET = 1', 'export const CHALLENGE_QUERY_BUDGET = 2'],
  ['thirty-one-byte result accepted', "{ exact: CHALLENGE_KEY_BYTES }", '{ min: CHALLENGE_KEY_BYTES - 1, max: CHALLENGE_KEY_BYTES }'],
  ['candidate 4096 accepted', 'raw >= CHALLENGE_SPACE', 'raw > CHALLENGE_SPACE'],
  ['five-byte MAC platform accepted', 'if (mac.length !== 6)', 'if (mac.length !== 5)'],
  ['candidate 4096 platform sample accepted', 'secretIndex >= CHALLENGE_SPACE', 'secretIndex > CHALLENGE_SPACE'],
  ['hidden index fixed at zero', 'secretIndex: () => randomBelow(CHALLENGE_SPACE),', 'secretIndex: () => 0,'],
  ['hidden index drawn from half the space', 'secretIndex: () => randomBelow(CHALLENGE_SPACE),', 'secretIndex: () => randomBelow(CHALLENGE_SPACE / 2),'],
  ['MAC address not drawn fresh', 'crypto.getRandomValues(mac)', 'void mac'],
  ['MAC address not locally administered', 'mac[0] = (mac[0] & 0xfe) | 0x02', 'mac[0] = mac[0] | 0'],
  ['boot window not drawn fresh', 'Math.floor(Date.now() / 1000) - randomBelow(86_400)', 'Math.floor(Date.now() / 1000) - 86_400'],
  ['third info call allowed', 'publicLimit: CHALLENGE_PUBLIC_LIMIT,', 'publicLimit: CHALLENGE_PUBLIC_LIMIT + 1,'],
  ['info reveals the hidden index', 'public_nonce: observedNonce.slice(),', 'public_nonce: observedNonce.slice(),\n          secret_index: secretIndex,'],
  ['info reports a wrong unknown-bit count', 'unknown_bits: CHALLENGE_UNKNOWN_BITS,', 'unknown_bits: CHALLENGE_UNKNOWN_BITS - 1,'],
  ['confirm returns the hidden nonce for any index', 'return candidateNonce(candidateSeed).slice()', 'return (candidate === secretIndex ? candidateNonce(candidateSeed) : observedNonce).slice()'],
  ['unconfirmed key explained as a wrong key', '? CHALLENGE_DETAILS.unconfirmed', '? CHALLENGE_DETAILS.wrongKey'],
]

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  })
}

function requirePass(command, args, label) {
  const result = run(command, args)
  if (result.error || result.status !== 0) throw new Error(`${label}\n${result.stdout}\n${result.stderr}`)
  return result
}

function artifactHash() {
  const dist = join(temporary, 'dist')
  const files = []
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry)
      if (statSync(path).isDirectory()) walk(path)
      else files.push(path)
    }
  }
  walk(dist)
  const hash = createHash('sha256')
  for (const file of files) {
    hash.update(relative(dist, file))
    hash.update(readFileSync(file))
  }
  return hash.digest('hex')
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed')
  return artifactHash()
}
const test = () => run('npx', ['vitest', 'run', testFile])
const restore = () => writeFileSync(join(temporary, sourceFile), original)
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
])
const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
}

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !skipped.has(relative(root, path).split(/[\\/]/)[0]),
  })
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir')
  const baselineTest = test()
  if (baselineTest.status !== 0) throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`)
  evidence.baselinePassed = true
  evidence.baselineArtifactSha256 = build()
  for (const [name, before, after] of mutations) {
    restore()
    const current = readFileSync(join(temporary, sourceFile), 'utf8')
    if (current.split(before).length !== 2) throw new Error(`${name}: mutation anchor must occur exactly once`)
    writeFileSync(join(temporary, sourceFile), current.replace(before, after))
    const mutantArtifactSha256 = build()
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`)
    }
    const result = test()
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '')
    const owner = owners[name]
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|expected|promise rejected/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`)
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true })
    console.log(`KILLED: ${name} (${owner}).`)
  }
  restore()
  const restoredTest = test()
  evidence.restoredArtifactSha256 = build()
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original
  if (!evidence.restored) throw new Error('restoration did not return the exact source, artifact and passing test')
  evidence.allKilled = evidence.mutations.length === mutations.length
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`)
  writeFileSync(join(root, 'mutation-evidence-challenge.json'), `${JSON.stringify(evidence, null, 2)}\n`)
} finally {
  rmSync(temporary, { recursive: true, force: true })
}
