/** Type declarations for scripts/lib/geo-db.mjs. */
export interface GeoRecord {
  country?: string
  countryCode?: string
  region?: string
  city?: string
  lat?: number
  lon?: number
  accuracyKm?: number
  timezone?: string
}

export interface AsnRecord {
  asn?: number
  org?: string
  countryCode?: string
}

export interface MmdbLikeReader {
  get(ip: string): object | null
  metadata?: object
  close?(): void
}

export declare const GEO_PROVIDER: string
export declare const GEO_ATTRIBUTION: string
export declare const GEO_LICENSE: { name: string; url: string }
export declare const GEO_CACHE_FILES: { city: string; asn: string; metadata: string }
export declare function readGeoMetadata(geoDir: string): Record<string, unknown> | null
export declare function inspectGeoCache(
  geoDir: string,
  options?: { requireGeo?: boolean },
): {
  geoDir: string
  cityPath: string
  asnPath: string
  metadata: Record<string, unknown> | null
  hasCity: boolean
  hasAsn: boolean
  available: boolean
  warnings: string[]
  requireGeo: boolean
}
export declare function openGeoReaders(
  geoDir: string,
  options?: { requireGeo?: boolean },
): {
  city: MmdbLikeReader | null
  asn: MmdbLikeReader | null
  metadata: Record<string, unknown> | null
  available: boolean
  warnings: string[]
  close(): void
}
export declare function cityRecordToGeo(record: object | null): GeoRecord | null
export declare function asnRecordToAsn(record: object | null): AsnRecord | null
export declare function ipVersion(ip: string): 0 | 4 | 6
export declare function lookupIp(
  ip: string,
  readers: { city?: MmdbLikeReader | null; asn?: MmdbLikeReader | null },
): { geo: GeoRecord | null; asn: AsnRecord | null }
export declare function openReaderBuffer(buffer: Buffer): MmdbLikeReader
export declare function metadataFromReader(metadata: object | undefined | null): Record<string, unknown>
export declare function readMmdbMetadata(file: string): Record<string, unknown>
