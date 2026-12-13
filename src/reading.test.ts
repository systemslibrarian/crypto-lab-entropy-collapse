import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { READING_DATA, readingSectionMarkup, withReading } from './reading'

const EXPECTED_DOIS = [
  '10.6028/NIST.SP.800-90Ar1',
  '10.1145/2976749.2978369',
  '10.6028/NIST.SP.800-90B',
  '10.1145/1644893.1644896',
] as const

describe('Entropy Collapse Further reading data', () => {
  it('pins the four verified DOIs and the official no-DOI USENIX paper', () => {
    const dois = Object.values(READING_DATA.papers).flatMap((paper) => 'doi' in paper ? [paper.doi] : [])
    expect(dois).toEqual([
      '10.6028/NIST.SP.800-90Ar1',
      '10.6028/NIST.SP.800-90B',
      '10.1145/2976749.2978369',
      '10.1145/1644893.1644896',
    ])
    expect(READING_DATA.papers.mining).toMatchObject({
      library: 'CL21358',
      url: expect.stringContaining('usenix.org/conference/usenixsecurity12'),
    })
  })

  it('names only existing exhibits and keeps decimal fractions out of card-note prose', () => {
    expect(Object.keys(READING_DATA.exhibits)).toEqual([
      'clone', 'fork', 'entropy', 'reseed', 'history', 'challenge',
    ])
    for (const entries of Object.values(READING_DATA.exhibits)) {
      for (const entry of entries) {
        expect(READING_DATA.papers[entry.paper]).toBeDefined()
        expect(entry.why).not.toMatch(/\d+\.\d+/)
      }
    }
    const card = withReading('challenge', {
      construction: 'construction', game: 'game', budget: 'budget', predict: 'predict',
    })
    expect(card.notes).toHaveLength(3)
    expect(card.links).toHaveLength(3)
  })

  it('renders the visible section in pinned first-use order with matching DOI text', () => {
    const markup = readingSectionMarkup()
    expect(markup).toContain('<h2 id="lecture-reading-title">Further reading</h2>')
    expect(markup).toContain('data-component-release="2026.12.10.1"')
    const positions = EXPECTED_DOIS.map((doi) => markup.indexOf(`>doi:${doi}</a>`))
    expect(positions.every((position) => position >= 0)).toBe(true)
    expect(positions).toEqual([...positions].sort((left, right) => left - right))
    for (const doi of EXPECTED_DOIS) {
      expect(markup).toContain(`href="https://doi.org/${doi}">doi:${doi}</a>`)
    }
    expect(markup).toContain('>Official source (no DOI)</a>')
  })

  it('keeps the README source list pinned to the same data module', () => {
    const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8')
    for (const paper of Object.values(READING_DATA.papers)) {
      expect(readme).toContain(`Catalog ${paper.library}`)
      expect(readme).toContain('doi' in paper ? `https://doi.org/${paper.doi}` : paper.url)
    }
  })
})
