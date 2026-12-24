import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { EXHIBIT_NOTES, READING_LIST, withReading } from './reading'
import { EXHIBITS } from './ui/strip'

const EXPECTED_DOIS = [
  '10.6028/NIST.SP.800-90Ar1',
  '10.1145/3133956.3133974',
  '10.1145/2976749.2978369',
  '10.1109/sp.2014.42',
  '10.6028/NIST.SP.800-90B',
  '10.1145/2508859.2516653',
  '10.1145/1644893.1644896',
] as const

/** The exhibits the labels and notes name, with the element id of each, in page order. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Clone the machine, clone every secret': 'clone',
  'fork() safety': 'fork',
  'Starve the seed, enumerate the key': 'entropy',
  'The reseed that was not': 'reseed',
  'This already happened': 'history',
  Challenge: 'challenge',
}

const read = (file: string): string => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
const generated = (file: string): string => {
  const text = read(file)
  return text.slice(
    text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
    text.indexOf('<!-- END GENERATED FURTHER READING -->'),
  )
}

describe('Entropy Collapse Further reading data', () => {
  it('pins the seven verified DOIs, the check dates and the official no-DOI USENIX paper', () => {
    expect(READING_LIST.flatMap((record) => record.doi ? [record.doi] : [])).toEqual(EXPECTED_DOIS)
    expect(READING_LIST.map((record) => record.catalogId)).toEqual([
      'CL11482', 'ARX-1708.08542v1', 'CL11361', 'CL12789', 'CL11467', 'CL21358', 'CL282', 'CL21380',
    ])
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual([
      '2026-12-13', '2026-12-24', '2026-12-13', '2026-12-24', '2026-12-13', '2026-12-13', '2026-12-24', '2026-12-13',
    ])
    expect(READING_LIST.find((record) => record.catalogId === 'CL21358')).toMatchObject({
      doi: null,
      officialSource: expect.stringContaining('usenix.org/conference/usenixsecurity12'),
    })
  })

  it('names only existing exhibits and keeps decimal fractions out of card-note prose', () => {
    expect(EXHIBITS.map(({ id }) => id)).toEqual(Object.values(EXHIBIT_IDS))
    const names = Object.keys(EXHIBIT_IDS)
    const named = new Set<string>()
    for (const record of READING_LIST) {
      // Each entry's label is exactly the exhibits its note speaks about, in page order.
      const inNote = names.filter((name) => record.note.includes(`${name}: `))
      expect(record.label).toBe(inNote.join(', '))
      inNote.forEach((name) => named.add(name))
      expect(record.note).not.toMatch(/\d+\.\d+/)
    }
    expect([...named].sort()).toEqual([...names].sort())

    const card = withReading('challenge', {
      construction: 'construction', game: 'game', budget: 'budget', predict: 'predict',
    })
    expect(card.notes).toHaveLength(3)
    expect(card.links).toEqual([
      { href: 'https://doi.org/10.6028/NIST.SP.800-90Ar1', label: 'Barker and Kelsey (2015), via its DOI' },
      { href: 'https://doi.org/10.6028/NIST.SP.800-90B', label: 'Turan et al. (2018), via its DOI' },
      {
        href: 'https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger',
        label: 'Heninger et al. (2012), official source (no DOI)',
      },
    ])
    for (const [index, { paper, why }] of EXHIBIT_NOTES.challenge.entries()) {
      const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === paper)!
      expect(why).not.toMatch(/\d+\.\d+/)
      expect(record.note.endsWith(`Challenge: ${why}`)).toBe(true)
      expect(card.notes![index]).toBe(`Read: ${record.citation} ${why}`)
    }
  })

  it('renders the visible section in pinned first-use order with matching DOI text', () => {
    const markup = generated('index.html')
    expect(markup).toContain('<h2 id="further-reading-title">Further reading</h2>')
    const positions = EXPECTED_DOIS.map((doi) => markup.indexOf(`>doi:${doi}</a>`))
    expect(positions.every((position) => position >= 0)).toBe(true)
    expect(positions).toEqual([...positions].sort((left, right) => left - right))
    for (const doi of EXPECTED_DOIS) {
      expect(markup).toContain(
        `href="https://doi.org/${doi}" target="_blank" rel="noopener noreferrer">doi:${doi}</a>`,
      )
    }
    expect(markup).toContain('>Official source (no DOI)</a>')
  })

  it('keeps the README source list pinned to the same data', () => {
    const readme = generated('README.md')
    for (const record of READING_LIST) {
      expect(readme).toContain(record.citation)
      expect(readme).toContain(record.doi ? `https://doi.org/${record.doi}` : record.officialSource)
    }
  })
})
