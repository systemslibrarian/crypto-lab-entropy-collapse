import { readFileSync } from 'node:fs'
import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

const SOLUTION = readFileSync(new URL('../python/solutions/seed_search.py', import.meta.url), 'utf8')
const NEGATIVE = `def recover(oracle) -> bytes:
    oracle.info()
    oracle.confirm(0)
    return bytes(32)
`
// Controls: the worked solution with one part of the idea removed.
const CONTROL_NO_CONFIRM = SOLUTION.replace('oracle.confirm(index)  #', '#')
const CONTROL_NO_SEARCH = SOLUTION.replace('range(1 << public["unknown_bits"])', 'range(1)')
// The page reads a whole float as an integer and a list of 32 numbers as bytes; python/oracle.py does the same.
const PAGE_CONVERSIONS = SOLUTION
  .replace('oracle.confirm(index)  #', 'oracle.confirm(float(index))  #')
  .replace('            return key', '            return list(key)')
// A broken rule ends the game, even when the program catches the error and then plays well.
const CAUGHT_ERROR = SOLUTION.replace(
  '    public = oracle.info()',
  '    public = oracle.info()\n    try:\n        oracle.confirm(-1)\n    except Exception:\n        pass',
)

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.goto('./#challenge')
  await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 })
}

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source)
  await page.locator('#student-trials').fill(String(trials))
  await page.locator('#student-run').click()
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 })
  await expect(page.locator('#student-completed')).toHaveText(String(trials))
  return Number(await page.locator('#student-wins').textContent())
}

test.describe('Python session-key recovery Challenge', () => {
  test.setTimeout(300_000)

  test('uses the standard entry, final placement, lazy runtime, deep links and visible reading section', async ({ page }) => {
    const pyodideRequests: string[] = []
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url())
    })
    await page.goto('.')
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    )
    await expect(page.locator('.challenge-callout + .exhibit-strip a')).toHaveCount(6)
    await expect(page.locator('.exhibit-strip a').last()).toHaveAttribute('href', '#challenge')
    await expect(page.locator('main > section').last()).toHaveId('challenge')
    await expect(page.locator('#further-reading')).toBeVisible()
    await expect(page.locator('main #further-reading')).toHaveCount(0)
    await expect(page.locator('#further-reading h2')).toHaveText('Further reading')
    await expect(page.locator('#further-reading li')).toHaveCount(5)
    expect(pyodideRequests).toEqual([])

    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`)
      await expect(page).toHaveURL(/#challenge$/)
      await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 })
    }
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge')
    await expect(page.locator('#challenge')).not.toHaveAttribute('aria-labelledby', /.+/)
    await expect(page.locator('.challenge-kind')).toHaveText('Recover')
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate')
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python')
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1')
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0)
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/)
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit'])
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'entropy-collapse-python-kit.zip')
    const reference = page.locator('#student-python-reference')
    await expect(reference).toContainText('def recover(oracle) -> bytes:')
    await expect(reference).toContainText('public = oracle.info()')
    await expect(reference).toContainText('nonce = oracle.confirm(index)')
    await expect(reference).not.toContainText('oracle.encrypt')
    await expect(reference).not.toContainText('forge')
    // The card asks what the full search will score: the page must not answer before a run.
    await expect(page.locator('#student-stat-explanation')).toContainText('1/4,096')
    await expect(page.locator('#student-stat-explanation')).not.toContainText('every game')
    expect(pyodideRequests).toEqual([])
  })

  test('the old and the new address of Further reading land on it, also after the Challenge above it has loaded', async ({ page }) => {
    for (const anchor of ['lecture-reading', 'further-reading']) {
      await page.goto('about:blank')
      await page.goto(`./#${anchor}`)
      await expect(page).toHaveURL(/#further-reading$/)
      await expect(page.locator('#student-code')).toBeAttached({ timeout: 60_000 })
      // Its top edge stands just under the sticky top bar: not behind it, and not pushed down.
      await expect.poll(() => page.evaluate(() => {
        const bar = document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom
        const top = document.querySelector('#further-reading')!.getBoundingClientRect().top
        return top >= bar && top <= bar + 60
      }), anchor).toBe(true)
    }
  })

  test('the Challenge loads when a reader scrolls to it or jumps to the end, and a failed load says so', async ({ page, context }) => {
    await page.goto('.')
    await expect(page.locator('#student-code')).toHaveCount(0)
    await page.locator('#challenge').scrollIntoViewIfNeeded()
    await expect(page.locator('#student-code')).toBeVisible({ timeout: 60_000 })

    const end = await context.newPage()
    await end.goto('.')
    await expect(end.locator('#student-code')).toHaveCount(0)
    await end.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight))
    await expect(end.locator('#student-code')).toBeAttached({ timeout: 60_000 })
    await end.close()

    const broken = await context.newPage()
    await broken.route('**/assets/student-challenge-*.js', (route) => route.fulfill({ status: 404, body: 'gone' }))
    await broken.goto('./#challenge')
    await expect(broken.locator('#challenge [role="alert"]')).toHaveText(
      'The Challenge workspace could not be loaded. Check your connection and reload the page.',
    )
    await expect(broken.locator('#challenge .challenge-loading')).toHaveCount(0)
    await broken.close()
  })

  test('the bounded seed search recovers every sampled key and the negative control never wins', async ({ page }) => {
    await enter(page)
    expect(await runBatch(page, SOLUTION, 10)).toBe(10)
    const firstId = await page.locator('#student-state').getAttribute('data-run-id')
    expect(await runBatch(page, NEGATIVE, 10)).toBe(0)
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId)
    await expect(page.locator('#student-stat-explanation')).toContainText('1/4,096')
    await expect(page.locator('#student-stat-explanation')).toContainText('2^-256')
  })

  test('the Run experiment button keeps 4.5:1 text contrast at rest and on hover', async ({ page }) => {
    await enter(page)
    await page.mouse.move(0, 0)
    for (const state of ['rest', 'hover']) {
      if (state === 'hover') await page.locator('#student-run').hover()
      const result = await new AxeBuilder({ page }).include('#student-run').withRules(['color-contrast']).analyze()
      expect(result.violations, state).toEqual([])
      expect(result.passes.map((rule) => rule.id), state).toContain('color-contrast')
    }
  })

  test('controls: without the confirm call or without the search, the same program loses', async ({ page }) => {
    expect(CONTROL_NO_CONFIRM).not.toBe(SOLUTION)
    expect(CONTROL_NO_SEARCH).not.toBe(SOLUTION)
    await enter(page)
    expect(await runBatch(page, CONTROL_NO_CONFIRM, 10)).toBe(0)
    await expect(page.locator('#student-trial')).toContainText('did not call oracle.confirm with the matching candidate index')
    // Searching candidate 0 only wins when the hidden index is 0: 1 game in 4,096. Two or more
    // wins in 10 games has a probability below 3 in a million.
    expect(await runBatch(page, CONTROL_NO_SEARCH, 10)).toBeLessThanOrEqual(1)
  })

  test('a caught error still ends the game, and whole floats and byte lists count as the kit counts them', async ({ page }) => {
    expect(CAUGHT_ERROR).not.toBe(SOLUTION)
    expect(PAGE_CONVERSIONS).not.toBe(SOLUTION)
    await enter(page)
    await page.locator('#student-code').fill(CAUGHT_ERROR)
    await page.locator('#student-run').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 })
    await expect(page.locator('#student-state')).toContainText('candidate index must be from 0 through 4095')
    await expect(page.locator('#student-completed')).toHaveText('0')
    expect(await runBatch(page, PAGE_CONVERSIONS, 10)).toBe(10)
  })

  test('edits retire results, no-op events preserve them, reruns are fresh and duplicates are ignored', async ({ page }) => {
    await enter(page)
    await page.locator('#student-code').fill(NEGATIVE)
    await page.locator('#student-trials').fill('10')
    await page.locator('#student-run').click()
    await page.locator('#student-run').dispatchEvent('click')
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 })
    const first = await page.locator('#student-state').getAttribute('data-run-id')
    await expect(page.locator('#student-batches-attempted')).toHaveText('1')
    await page.locator('#student-code').dispatchEvent('input')
    await page.locator('#student-trials').dispatchEvent('input')
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!)
    await page.locator('#student-run').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 })
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first)
    await expect(page.locator('#student-batches-attempted')).toHaveText('2')
    await page.locator('#student-code').fill(`${NEGATIVE}\n# changed\n`)
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired')
    await expect(page.locator('#student-state')).toContainText('Run again')
  })

  test('wrong schemas, over-budget calls, exceptions, timeout and oversized sharing fail closed', async ({ page }) => {
    await enter(page)
    for (const [source, message] of [
      ['def recover(oracle) -> bytes:\n    return "not bytes"\n', 'must be a byte array'],
      ['def recover(oracle) -> bytes:\n    oracle.confirm(0)\n    oracle.confirm(0)\n    return bytes(32)\n', 'Over budget'],
      ["def recover(oracle) -> bytes:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source)
      await page.locator('#student-run').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 })
      await expect(page.locator('#student-state')).toContainText(message)
      await expect(page.locator('#student-completed')).toHaveText('0')
    }
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    while True:\n        pass\n')
    await page.locator('#student-run').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 })
    await expect(page.locator('#student-state')).toContainText('time limit')
    expect(await runBatch(page, NEGATIVE, 10)).toBe(0)
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${NEGATIVE}`)
    await page.locator('#student-share').click()
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link')
  })

  test('runtime-load failure names the cause, links the kit, and later recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }))
    await enter(page)
    await page.locator('#student-code').fill(NEGATIVE)
    await page.locator('#student-run').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 })
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded')
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'entropy-collapse-python-kit.zip')
    await page.unroute('**/pyodide/**')
    expect(await runBatch(page, NEGATIVE, 10)).toBe(0)
  })

  test('Share my solution stores only code in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page)
    await page.locator('#student-code').fill(NEGATIVE)
    await page.locator('#student-share').click()
    const link = await page.locator('#student-share-link').inputValue()
    const url = new URL(link)
    expect(url.search).toBe('')
    expect(url.hash.startsWith('#share=')).toBe(true)
    const second = await context.newPage()
    const requests: string[] = []
    second.on('request', (request) => requests.push(request.url()))
    await second.goto(link)
    await expect(second.locator('#student-code')).toHaveValue(NEGATIVE)
    await expect(second.locator('#student-share-status')).toContainText('It has not been run')
    await expect(second.locator('#student-attempted')).toHaveText('0')
    expect(requests.some((request) => request.includes('share='))).toBe(false)
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false)
    await second.close()
  })
})
