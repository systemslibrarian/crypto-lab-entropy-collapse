import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments'
import readingList from './reading.json'

/** One record of src/reading.json, the page's Further reading list. scripts/reading-sync.mjs
 * (npm run reading:write) writes that list into index.html and README.md. For the five entries
 * checked on 13 December 2026, relevant sections were read from the Master Catalog copies before
 * the notes were written. The three checked on 24 December 2026 rest on their OpenAlex records
 * and abstracts. */
export interface ReadingRecord {
  readonly label: string
  readonly citation: string
  readonly doi: string | null
  readonly officialSource?: string
  readonly linkLabel?: string
  readonly noDoiReason?: string
  readonly catalogId: string
  readonly checkedUtc: string
  readonly note: string
}

export const READING_LIST: readonly ReadingRecord[] = readingList

/** The three Further reading entries the Challenge card cites, by DOI or official source, under
 * the short names the card's links show. */
const DRBG = '10.6028/NIST.SP.800-90Ar1'
const ENTROPY = '10.6028/NIST.SP.800-90B'
const MINING =
  'https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger'
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [DRBG]: 'Barker and Kelsey (2015)',
  [ENTROPY]: 'Turan et al. (2018)',
  [MINING]: 'Heninger et al. (2012)',
}

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === key)
  if (!record) throw new Error(`The Challenge cites ${key}, which is not in src/reading.json.`)
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short: SHORT_NAMES[key]!,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  }
}

/** The card's own sentence for each entry. The same sentences close those entries' notes in
 * src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: DRBG, why: 'The HMAC_DRBG instantiate and generate algorithms are the exact deterministic mechanism the exercise reproduces.' },
    { paper: ENTROPY, why: 'The entropy-source distinction motivates declaring the toy candidate distribution instead of treating byte count as entropy.' },
    { paper: MINING, why: 'The boot-time failure mode motivates the public machine identifiers and bounded early-boot candidate space.' },
  ],
} as const

const CARD_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
}

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card)
}
