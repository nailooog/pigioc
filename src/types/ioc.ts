/**
 * Pig IOC data model — frozen contract shared by the crawlers, the data
 * pipeline, the static API artifacts and the web UI.
 */

/** Indicator types published by the service. */
export type IocType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'md5' | 'sha1' | 'sha256' | 'cve' | 'cidr'

/** Normalized threat categories used for filtering and statistics. */
export type ThreatCategory =
  | 'c2'
  | 'malware'
  | 'malware-distribution'
  | 'phishing'
  | 'botnet'
  | 'scanner'
  | 'spam'
  | 'tor'
  | 'proxy'
  | 'ransomware'
  | 'exploit'
  | 'apt'
  | 'bruteforce'
  | 'suspicious'
  | 'other'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type SourceCategory = 'open-ioc' | 'cert' | 'government' | 'vendor' | 'community' | 'wechat' | 'research'

export type IocStatus = 'active' | 'expired' | 'whitelisted'

export type SourceStatus = 'ok' | 'degraded' | 'failed' | 'skipped' | 'disabled'

/** Geographic location resolved from an offline geo database. */
export interface GeoInfo {
  /** Country display name (English). */
  country?: string
  /** ISO 3166-1 alpha-2 country code. */
  countryCode?: string
  /** Subdivision / province / state. */
  region?: string
  city?: string
  /** Latitude in decimal degrees. */
  lat?: number
  /** Longitude in decimal degrees. */
  lon?: number
  /** Accuracy radius in kilometres when the database provides it. */
  accuracyKm?: number
  /** IANA time zone when available. */
  timezone?: string
}

/** Autonomous-system information. */
export interface AsnInfo {
  asn?: number
  org?: string
  countryCode?: string
}

/** Provenance entry describing where an indicator was observed. */
export interface SourceRef {
  /** Stable source id from sources/*.yaml. */
  id: string
  /** Human-readable source name. */
  name?: string
  /** Source category (open feed, CERT, vendor, WeChat bridge, …). */
  category?: SourceCategory
  /** Homepage of the source. */
  url?: string
  /** Exact feed/article URL the observation came from. */
  feedUrl?: string
  /** ISO-8601 timestamp when this source first reported the indicator. */
  firstSeen?: string
  /** ISO-8601 timestamp when this source last reported the indicator. */
  lastSeen?: string
  /** Per-source confidence hint (0–100) supplied by the crawler. */
  confidence?: number
  /** Source license identifier for attribution. */
  license?: string
}

/** A single normalized, deduplicated threat indicator. */
export interface Indicator {
  /** Canonical normalized value (lowercase domain/punycode, canonical IP, …). */
  value: string
  type: IocType
  /** Defanged representation safe for display (e.g. `1[.]2[.]3[.]4`). */
  defanged?: string
  categories: ThreatCategory[]
  tags: string[]
  severity: Severity
  /** Confidence (0–100) after cross-source corroboration. */
  confidence: number
  /** Overall intelligence quality score (0–100). */
  quality: number
  sources: SourceRef[]
  /** Number of independent observations contributing to this record. */
  observations: number
  /** ISO-8601 timestamps. */
  firstSeen: string
  lastSeen: string
  status: IocStatus
  geo?: GeoInfo
  asn?: AsnInfo
  /** Related CVE identifiers extracted from the source context. */
  cves?: string[]
  /** Malware / campaign / threat-actor family label. */
  family?: string
  /** Related indicator values (e.g. a domain linked to an IP). */
  related?: string[]
}

/** Source catalog entry published in meta.json and rendered by the UI. */
export interface IntelSourceInfo {
  id: string
  name: string
  category: SourceCategory
  /** Source homepage. */
  homepage?: string
  /** Actual feed / list URL. */
  feedUrl?: string
  format: string
  language?: string
  /** SPDX-style license identifier or short license label. */
  license?: string
  licenseUrl?: string
  /** Required attribution text. */
  attribution?: string
  /** Whether the data may be republished on this service. */
  redistribute: boolean
  enabled: boolean
  status: SourceStatus
  lastRun?: string
  lastSuccess?: string
  /** Number of indicators contributed in the last successful run. */
  indicators?: number
  /** True when the source is tracked but excluded from published data. */
  excluded?: boolean
  /** Machine-readable exclusion reason (e.g. redistribution-disabled). */
  exclusionReason?: string
  error?: string
}

/** Build statistics published in `meta.json` for transparency. */
export interface IntelBuildStats {
  observations?: number
  dropped?: number
  dropReasons?: Record<string, number>
  mergeInput?: number
  multiSource?: number
  redistribution?: {
    sources: string[]
    observations: number
  }
  qualityGate?: {
    minQuality?: number
    minConfidence?: number
    expiredDropped?: number
    whitelistedExcluded?: number
    belowQuality?: number
  }
  caps?: {
    maxIndicators?: number
    perSourceMax?: number
    selected?: number
    truncated?: boolean
    candidates?: number
  }
  geo?: {
    ipIndicators?: number
    domainsResolved?: number
    countries?: number
  }
}

/** Geo database provenance. */
export interface GeoDbInfo {
  provider: string
  license: string
  licenseUrl?: string
  attribution: string
  updatedAt?: string
  cityDb?: boolean
  asnDb?: boolean
}

/** `data/v1/meta.json` — entry point for the static API. */
export interface IntelMeta {
  schema: 1
  generatedAt: string
  /** Deterministic build identifier (timestamp + content hash). */
  buildId: string
  counts: {
    indicators: number
    active: number
    byType: Partial<Record<IocType, number>>
    byCategory: Partial<Record<ThreatCategory, number>>
    bySeverity: Partial<Record<Severity, number>>
    byCountry: Record<string, number>
    sources: number
  }
  /** Bucket count used by the lookup shards for each type. */
  buckets: Partial<Record<IocType, number>>
  feedPageSize: number
  sources: IntelSourceInfo[]
  geo: GeoDbInfo
  license: {
    name: string
    url: string
  }
  attribution: string[]
  /** Build statistics (counts of observations, exclusions, caps, geo coverage). */
  stats?: IntelBuildStats
  /** Full export assets (published via GitHub Releases). */
  dumps?: Array<{
    type: string
    title: string
    url: string
    format: string
    bytes?: number
    sha256?: string
  }>
}

/** `data/v1/lookup/<type>/<bucket>.json` — exact-match lookup shard. */
export interface LookupShard {
  schema: 1
  type: IocType
  bucket: number
  generatedAt: string
  /** canonical value -> indicator */
  items: Record<string, Indicator>
}

/** `data/v1/feeds/<type>/<page>.json` — browsable feed page. */
export interface FeedPage {
  schema: 1
  type: IocType
  page: number
  pageSize: number
  total: number
  generatedAt: string
  items: Indicator[]
}

/** `data/v1/feeds/<type>/index.json` — feed index and facets. */
export interface FeedIndex {
  schema: 1
  type: IocType
  total: number
  pages: number
  pageSize: number
  generatedAt: string
  categories: Partial<Record<ThreatCategory, number>>
  sources: Record<string, number>
  countries: Record<string, number>
}

/** Per-country aggregate used by the world map. */
export interface GeoCountryStat {
  code: string
  name: string
  count: number
  lat: number
  lon: number
}

/** `data/v1/geo/countries.json` — map data. */
export interface GeoStats {
  schema: 1
  generatedAt: string
  total: number
  countries: GeoCountryStat[]
}

/** Raw observation emitted by the crawlers into `.crawl-output/raw.ndjson`. */
export interface RawObservation {
  /** Stable source id from sources/*.yaml. */
  sourceId: string
  sourceCategory: SourceCategory
  /** Source homepage. */
  sourceUrl?: string
  /** Feed/article URL that produced this observation. */
  feedUrl?: string
  /** Raw indicator text before normalization (may be defanged). */
  value: string
  /** Type hint; the pipeline re-validates and may reclassify. */
  type?: IocType
  /** When the crawler observed the indicator (ISO-8601). */
  observedAt: string
  firstSeen?: string
  lastSeen?: string
  tags?: string[]
  categories?: ThreatCategory[]
  family?: string
  cves?: string[]
  /** Short context snippet (≤300 chars) used for classification/enrichment. */
  context?: string
  /** Source-provided confidence hint (0–100). */
  confidenceHint?: number
}

/** Per-source crawl status written to `.crawl-output/run.json`. */
export interface CrawlSourceStatus {
  id: string
  name?: string
  category?: SourceCategory
  status: SourceStatus
  startedAt: string
  finishedAt?: string
  records: number
  requests: number
  bytes: number
  error?: string
  fallback?: string
}

/** Run summary produced by the crawler and consumed by the builder/gate. */
export interface CrawlRunSummary {
  schema: 1
  startedAt: string
  finishedAt: string
  durationMs: number
  sources: CrawlSourceStatus[]
  totals: {
    records: number
    sourcesOk: number
    sourcesFailed: number
    sourcesDegraded: number
  }
  degraded: boolean
}
