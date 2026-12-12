/** Type declarations for scripts/lib/geo.mjs. */
import type { AsnRecord, GeoRecord, MmdbLikeReader } from './geo-db.mjs'

export interface GeoIndicator {
  type: string
  value: string
  geo?: GeoRecord
  asn?: AsnRecord
  [key: string]: unknown
}

export interface GeoEnricher {
  init(): Promise<{ available: boolean; warnings: string[] }>
  enrichIndicator(indicator: GeoIndicator): Promise<GeoIndicator>
  enrichAll(indicators: GeoIndicator[]): Promise<GeoIndicator[]>
  stats(): Record<string, unknown> & { available: boolean; ipsSeen: number; ipsGeolocated: number }
  geoInfo(): {
    provider: string
    license: string
    licenseUrl?: string
    attribution: string
    updatedAt?: string
    cityDb?: boolean
    asnDb?: boolean
  }
  close(): void
}

export declare function createGeoEnricher(options?: {
  geoDir?: string
  requireGeo?: boolean
  resolveDomains?: boolean
  domainLimit?: number
  concurrency?: number
  timeoutMs?: number
  resolver?: { resolve4(host: string): Promise<string[]>; resolve6(host: string): Promise<string[]> }
  readers?: { city?: MmdbLikeReader | null; asn?: MmdbLikeReader | null }
  precomputedGeo?: Record<string, { geo?: GeoRecord; asn?: AsnRecord }> | null
}): GeoEnricher
export declare const GEO_DEFAULTS: Record<string, number | boolean>
