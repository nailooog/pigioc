/** Type declarations for scripts/lib/dedupe.mjs. */
export interface NormalizedObservation {
  type: string
  value: string
  sourceId: string
  sourceName?: string
  sourceCategory?: string
  sourceUrl?: string
  feedUrl?: string
  license?: string
  attribution?: string
  observedAt?: string
  firstSeen?: string
  lastSeen?: string
  tags?: string[]
  categories?: string[]
  family?: string
  cves?: string[]
  context?: string
  confidenceHint?: number
  structured?: boolean
}

export interface MergedIndicator {
  type: string
  value: string
  sources: Array<Record<string, unknown>>
  sourceCount: number
  sourceCategories: string[]
  observations: number
  firstSeen: string | null
  lastSeen: string | null
  categories: string[]
  tags: string[]
  cves: string[]
  family?: string
  contexts: string[]
  related: string[]
  confidenceHintMax: number
  extraction: 'structured' | 'article'
  description: null
}

export declare function sourceEntryKey(observation: NormalizedObservation): string
export declare function observationRecordKey(observation: NormalizedObservation): string
export declare function mergeObservations(
  observations: NormalizedObservation[],
  options?: { maxRelated?: number; relatedTypes?: string[] },
): MergedIndicator[]
export declare function indexSourceCatalog(catalog: unknown): Map<string, Record<string, unknown>>
