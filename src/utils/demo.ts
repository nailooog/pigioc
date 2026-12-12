/**
 * Local design-preview dataset.
 *
 * The real service is built from public feeds by the CI pipeline and served
 * from `public/data/v1/`. This module only supplies the same shapes when that
 * data is unavailable during development; the API layer gates it behind
 * `import.meta.env.DEV` so a production build never invents data.
 */
import type {
  FeedIndex,
  FeedPage,
  GeoCountryStat,
  GeoStats,
  Indicator,
  IntelMeta,
  IntelSourceInfo,
  IocType,
  Severity,
  SourceCategory,
  SourceRef,
  ThreatCategory,
} from '@/types'
import { defang } from './indicator'

const PAGE_SIZE = 250
const PROVIDER = 'DB-IP Lite'
const LICENSE = { name: 'MIT', url: 'https://opensource.org/license/mit' }
const GENERATED_AT = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString()
const BUILD_ID = `preview-${GENERATED_AT.slice(0, 10)}`

/* -------------------------------------------------------------------------- */
/* Deterministic PRNG                                                         */
/* -------------------------------------------------------------------------- */

function mulberry32(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let value = state
    value = Math.imul(value ^ (value >>> 15), value | 1)
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61)
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296
  }
}

function pick<T>(rng: () => number, values: readonly T[]): T {
  const value = values[Math.floor(rng() * values.length)]
  if (value === undefined) throw new Error('demo dataset: empty vocabulary')
  return value
}

function between(rng: () => number, min: number, max: number): number {
  return min + rng() * (max - min)
}

function integer(rng: () => number, min: number, max: number): number {
  return Math.floor(between(rng, min, max + 1))
}

function weighted<T>(rng: () => number, entries: ReadonlyArray<readonly [T, number]>): T {
  const total = entries.reduce((sum, entry) => sum + entry[1], 0)
  let roll = rng() * total
  for (const [value, weight] of entries) {
    roll -= weight
    if (roll <= 0) return value
  }
  const last = entries[entries.length - 1]
  if (!last) throw new Error('demo dataset: empty weighting')
  return last[0]
}

function isoDaysAgo(days: number): string {
  return new Date(Date.parse(GENERATED_AT) - days * 24 * 60 * 60 * 1000).toISOString()
}

function hex(rng: () => number, length: number): string {
  const alphabet = '0123456789abcdef'
  let value = ''
  for (let index = 0; index < length; index += 1) value += alphabet[integer(rng, 0, 15)]
  return value
}

/* -------------------------------------------------------------------------- */
/* Vocabularies                                                               */
/* -------------------------------------------------------------------------- */

interface CountrySeed {
  code: string
  name: string
  lat: number
  lon: number
  weight: number
}

const COUNTRIES: readonly CountrySeed[] = [
  { code: 'US', name: 'United States', lat: 38.0, lon: -97.0, weight: 18 },
  { code: 'CN', name: 'China', lat: 35.0, lon: 104.0, weight: 12 },
  { code: 'RU', name: 'Russia', lat: 60.0, lon: 100.0, weight: 9 },
  { code: 'DE', name: 'Germany', lat: 51.0, lon: 9.0, weight: 8 },
  { code: 'NL', name: 'Netherlands', lat: 52.1, lon: 5.3, weight: 7 },
  { code: 'FR', name: 'France', lat: 46.2, lon: 2.2, weight: 6 },
  { code: 'GB', name: 'United Kingdom', lat: 54.0, lon: -2.0, weight: 5 },
  { code: 'BR', name: 'Brazil', lat: -10.0, lon: -55.0, weight: 5 },
  { code: 'IN', name: 'India', lat: 21.0, lon: 78.0, weight: 5 },
  { code: 'SG', name: 'Singapore', lat: 1.35, lon: 103.8, weight: 4 },
  { code: 'JP', name: 'Japan', lat: 36.0, lon: 138.0, weight: 4 },
  { code: 'HK', name: 'Hong Kong', lat: 22.3, lon: 114.2, weight: 3 },
  { code: 'UA', name: 'Ukraine', lat: 49.0, lon: 32.0, weight: 3 },
  { code: 'TR', name: 'Türkiye', lat: 39.0, lon: 35.0, weight: 3 },
  { code: 'VN', name: 'Vietnam', lat: 16.0, lon: 106.0, weight: 3 },
  { code: 'KR', name: 'South Korea', lat: 36.5, lon: 127.8, weight: 2 },
  { code: 'CA', name: 'Canada', lat: 56.0, lon: -106.0, weight: 2 },
  { code: 'AU', name: 'Australia', lat: -25.0, lon: 134.0, weight: 2 },
  { code: 'SE', name: 'Sweden', lat: 62.0, lon: 15.0, weight: 2 },
  { code: 'RO', name: 'Romania', lat: 45.9, lon: 24.9, weight: 2 },
  { code: 'ID', name: 'Indonesia', lat: -2.0, lon: 118.0, weight: 2 },
  { code: 'TH', name: 'Thailand', lat: 15.0, lon: 101.0, weight: 1 },
  { code: 'PL', name: 'Poland', lat: 52.0, lon: 19.0, weight: 1 },
  { code: 'ES', name: 'Spain', lat: 40.0, lon: -4.0, weight: 1 },
  { code: 'IT', name: 'Italy', lat: 42.8, lon: 12.8, weight: 1 },
  { code: 'MX', name: 'Mexico', lat: 23.6, lon: -102.5, weight: 1 },
  { code: 'ZA', name: 'South Africa', lat: -29.0, lon: 24.0, weight: 1 },
  { code: 'AE', name: 'United Arab Emirates', lat: 24.0, lon: 54.0, weight: 1 },
  { code: 'IL', name: 'Israel', lat: 31.5, lon: 35.0, weight: 1 },
  { code: 'TW', name: 'Taiwan', lat: 23.7, lon: 121.0, weight: 1 },
  { code: 'IR', name: 'Iran', lat: 32.0, lon: 53.0, weight: 1 },
  { code: 'KZ', name: 'Kazakhstan', lat: 48.0, lon: 68.0, weight: 1 },
]

const CITIES: readonly string[] = [
  'Ashburn',
  'Frankfurt',
  'Amsterdam',
  'Singapore',
  'Moscow',
  'São Paulo',
  'Mumbai',
  'Hong Kong',
  'Tokyo',
  'Kyiv',
  'Istanbul',
  'London',
  'Paris',
  'Toronto',
  'Sydney',
  'Bucharest',
  'Jakarta',
  'Seoul',
  'Dubai',
  'Warsaw',
]

const ASN_ORGS: readonly string[] = [
  'Example Cloud Services',
  'Example Transit Networks',
  'Example Hosting Group',
  'Example Telecom',
  'Example Data Systems',
  'Example Edge Networks',
  'Example Broadband',
  'Example Security Labs',
]

const CATEGORY_WEIGHTS: ReadonlyArray<readonly [ThreatCategory, number]> = [
  ['malware', 18],
  ['phishing', 16],
  ['c2', 14],
  ['malware-distribution', 10],
  ['botnet', 8],
  ['scanner', 7],
  ['exploit', 7],
  ['spam', 5],
  ['ransomware', 4],
  ['bruteforce', 4],
  ['apt', 3],
  ['tor', 2],
  ['proxy', 2],
  ['suspicious', 3],
  ['other', 2],
]

const SEVERITY_WEIGHTS: ReadonlyArray<readonly [Severity, number]> = [
  ['critical', 9],
  ['high', 24],
  ['medium', 33],
  ['low', 23],
  ['info', 11],
]

const FAMILIES: readonly string[] = [
  'PigLoader',
  'Copper Kite',
  'Silent Meridian',
  'GlassHarbor',
  'Nightjar',
  'RedPollen',
  'TidalLock',
  'Obsidian Finch',
]

const TAGS: readonly string[] = [
  'botnet',
  'bruteforce',
  'c2',
  'credential-theft',
  'downloader',
  'exploit-kit',
  'loader',
  'maldoc',
  'phishing-kit',
  'ransomware',
  'scanner',
  'webinject',
]

const DOMAIN_WORDS: readonly string[] = [
  'login-secure',
  'account-verify',
  'webmail-access',
  'cloud-sync',
  'invoice-portal',
  'update-service',
  'api-gateway',
  'cdn-static',
  'mail-relay',
  'auth-check',
  'bank-alert',
  'parcel-track',
  'payment-confirm',
  'support-ticket',
  'vpn-access',
  'file-share',
  'docs-share',
  'portal-login',
  'secure-connect',
  'id-verify',
  'signin-check',
  'office-suite',
  'drive-backup',
  'account-recovery',
]

const DOMAIN_BASES: readonly string[] = [
  'northwind',
  'meridian',
  'keystone',
  'harborline',
  'granite',
  'lumen',
  'anchor',
  'cedar',
  'vector',
  'atlas',
  'beacon',
  'orbit',
]

const URL_PATHS: readonly string[] = [
  'download/invoice-4821.html',
  'auth/verify?session=9f2c',
  'static/update/agent.zip',
  'gate.php?id=84',
  'docs/id/signin',
  'payload/loader.bin',
  'api/v2/token',
  'support/case/verify',
  'assets/js/redirect',
  'files/tracking/3821',
]

interface DemoSourceSeed {
  id: string
  name: string
  category: SourceCategory
  format: string
  language: string
  license: string
  attribution?: string
  homepage?: string
  status: IntelSourceInfo['status']
  enabled: boolean
  redistribute: boolean
  weight: number
  error?: string
}

const SOURCE_SEEDS: readonly DemoSourceSeed[] = [
  { id: 'open-blocklist', name: 'Open Blocklist Exchange', category: 'open-ioc', format: 'txt', language: 'en', license: 'CC0-1.0', homepage: 'https://example.org/open-blocklist', status: 'ok', enabled: true, redistribute: true, weight: 12 },
  { id: 'threat-stream', name: 'Threat Stream Mirror', category: 'open-ioc', format: 'json', language: 'en', license: 'CC BY 4.0', attribution: 'Threat Stream Mirror, CC BY 4.0', homepage: 'https://example.org/threat-stream', status: 'ok', enabled: true, redistribute: true, weight: 10 },
  { id: 'c2-radar', name: 'C2 Radar', category: 'open-ioc', format: 'json', language: 'en', license: 'MIT', homepage: 'https://example.org/c2-radar', status: 'ok', enabled: true, redistribute: true, weight: 8 },
  { id: 'spam-blocklist', name: 'Spam Blocklist', category: 'open-ioc', format: 'hosts', language: 'en', license: 'CC0-1.0', homepage: 'https://example.org/spam-blocklist', status: 'degraded', enabled: true, redistribute: true, weight: 5, error: 'upstream returned truncated payload' },
  { id: 'national-cert', name: 'National CERT Notices', category: 'cert', format: 'html-article', language: 'en', license: 'CC BY 4.0', attribution: 'National CERT', homepage: 'https://example.org/cert', status: 'ok', enabled: true, redistribute: true, weight: 8 },
  { id: 'regional-cert', name: 'Regional CERT Advisories', category: 'cert', format: 'rss', language: 'en', license: 'CC BY 4.0', attribution: 'Regional CERT', homepage: 'https://example.org/regional-cert', status: 'ok', enabled: true, redistribute: true, weight: 6 },
  { id: 'cn-cert', name: 'CNCERT Bulletin', category: 'cert', format: 'html-list', language: 'zh-CN', license: 'CC BY 4.0', attribution: 'CNCERT', homepage: 'https://example.org/cn-cert', status: 'ok', enabled: true, redistribute: true, weight: 6 },
  { id: 'gov-threat', name: 'Government Threat Feed', category: 'government', format: 'csv', language: 'en', license: 'Public Domain', homepage: 'https://example.org/gov-threat', status: 'ok', enabled: true, redistribute: true, weight: 5 },
  { id: 'vendor-cloud', name: 'Vendor Research: Cloud', category: 'vendor', format: 'json', language: 'en', license: 'Apache-2.0', attribution: 'Vendor Research Cloud, Apache-2.0', homepage: 'https://example.org/vendor-cloud', status: 'ok', enabled: true, redistribute: true, weight: 5 },
  { id: 'vendor-network', name: 'Vendor Research: Network', category: 'vendor', format: 'html-article', language: 'en', license: 'CC BY 4.0', homepage: 'https://example.org/vendor-network', status: 'skipped', enabled: true, redistribute: true, weight: 3, error: 'no update since last run' },
  { id: 'community-hunters', name: 'Community Hunters', category: 'community', format: 'json', language: 'en', license: 'MIT', homepage: 'https://example.org/hunters', status: 'ok', enabled: true, redistribute: true, weight: 5 },
  { id: 'community-forums', name: 'Community Forums', category: 'community', format: 'html-list', language: 'en', license: 'CC BY-SA 4.0', attribution: 'Community Forums contributors', homepage: 'https://example.org/forums', status: 'ok', enabled: true, redistribute: true, weight: 3 },
  { id: 'wechat-bridge', name: 'WeChat Security Bridge', category: 'wechat', format: 'rss', language: 'zh-CN', license: 'CC BY 4.0', attribution: 'WeChat Security Bridge', homepage: 'https://example.org/wechat-bridge', status: 'ok', enabled: true, redistribute: true, weight: 4 },
  { id: 'wechat-digest', name: 'WeChat Threat Digest', category: 'wechat', format: 'rss', language: 'zh-CN', license: 'CC BY 4.0', attribution: 'WeChat Threat Digest', homepage: 'https://example.org/wechat-digest', status: 'failed', enabled: true, redistribute: true, weight: 2, error: 'feed endpoint timed out' },
  { id: 'malware-lab', name: 'Malware Lab Notes', category: 'research', format: 'html-article', language: 'en', license: 'CC BY 4.0', attribution: 'Malware Lab Notes', homepage: 'https://example.org/malware-lab', status: 'ok', enabled: true, redistribute: true, weight: 4 },
  { id: 'apt-research', name: 'APT Research Collective', category: 'research', format: 'json', language: 'en', license: 'CC BY-NC 4.0', attribution: 'APT Research Collective', homepage: 'https://example.org/apt-research', status: 'ok', enabled: true, redistribute: true, weight: 3 },
  { id: 'phishing-watch', name: 'Phishing Watch', category: 'community', format: 'csv', language: 'en', license: 'CC0-1.0', homepage: 'https://example.org/phishing-watch', status: 'ok', enabled: true, redistribute: true, weight: 4 },
  { id: 'tor-exits', name: 'Tor Exit List', category: 'open-ioc', format: 'txt', language: 'en', license: 'CC0-1.0', homepage: 'https://example.org/tor-exits', status: 'disabled', enabled: false, redistribute: false, weight: 0 },
]

/* -------------------------------------------------------------------------- */
/* Generation                                                                 */
/* -------------------------------------------------------------------------- */

const rng = mulberry32(0x9e3779b9)

const validSources = SOURCE_SEEDS.filter((source) => source.enabled && source.redistribute)

function sourceRefs(): SourceRef[] {
  const count = weighted(rng, [
    [1, 62],
    [2, 27],
    [3, 11],
  ] as const)
  const refs: SourceRef[] = []
  const used = new Set<string>()
  for (let index = 0; index < count; index += 1) {
    const seed = weighted(
      rng,
      validSources.map((source) => [source, source.weight] as const),
    )
    if (used.has(seed.id)) continue
    used.add(seed.id)
    const first = between(rng, 2, 260)
    const last = between(rng, 0, first)
    refs.push({
      id: seed.id,
      name: seed.name,
      category: seed.category,
      url: seed.homepage,
      feedUrl: seed.homepage ? `${seed.homepage}/feed` : undefined,
      firstSeen: isoDaysAgo(first),
      lastSeen: isoDaysAgo(last),
      confidence: integer(rng, 40, 99),
      license: seed.license,
    })
  }
  return refs
}

function geoFor(country: CountrySeed): Indicator['geo'] {
  return {
    country: country.name,
    countryCode: country.code,
    region: `${country.name} Region`,
    city: pick(rng, CITIES),
    lat: Number((country.lat + between(rng, -6, 6)).toFixed(2)),
    lon: Number((country.lon + between(rng, -8, 8)).toFixed(2)),
    accuracyKm: integer(rng, 10, 200),
    timezone: 'UTC',
  }
}

function asnFor(country: CountrySeed): Indicator['asn'] {
  return {
    asn: integer(rng, 64496, 64511),
    org: pick(rng, ASN_ORGS),
    countryCode: country.code,
  }
}

function buildIndicator(type: IocType, value: string, country: CountrySeed | null): Indicator {
  const lastDays = Math.pow(rng(), 1.6) * 21
  const firstDays = lastDays + Math.pow(rng(), 1.2) * 200 + 1
  const categoryCount = weighted(rng, [
    [1, 72],
    [2, 23],
    [3, 5],
  ] as const)
  const categories: ThreatCategory[] = []
  while (categories.length < categoryCount) {
    const category = weighted(rng, CATEGORY_WEIGHTS)
    if (!categories.includes(category)) categories.push(category)
  }
  const severity = weighted(rng, SEVERITY_WEIGHTS)
  const confidence = integer(rng, 42, 99)
  const sources = sourceRefs()
  const tags: string[] = []
  const tagCount = integer(rng, 0, 3)
  while (tags.length < tagCount) {
    const tag = pick(rng, TAGS)
    if (!tags.includes(tag)) tags.push(tag)
  }
  const cves: string[] = []
  if (rng() < 0.18) {
    cves.push(`CVE-2026-${52000 + integer(rng, 0, 999)}`)
    if (rng() < 0.25) cves.push(`CVE-2025-${41000 + integer(rng, 0, 999)}`)
  }
  const family = rng() < 0.42 ? pick(rng, FAMILIES) : undefined
  const isIp = type === 'ipv4' || type === 'ipv6' || type === 'cidr'
  const indicator: Indicator = {
    value,
    type,
    defanged: defang(value, type),
    categories,
    tags,
    severity,
    confidence,
    quality: Math.max(20, Math.min(99, confidence + integer(rng, -14, 9))),
    sources,
    observations: sources.length + integer(rng, 0, 9),
    firstSeen: isoDaysAgo(firstDays),
    lastSeen: isoDaysAgo(lastDays),
    status: 'active',
    cves: cves.length > 0 ? cves : undefined,
    family,
    geo: isIp && country ? geoFor(country) : undefined,
    asn: isIp && country ? asnFor(country) : undefined,
  }
  return indicator
}

function generateIndicators(): Indicator[] {
  const indicators: Indicator[] = []

  for (let index = 0; index < 300; index += 1) {
    const country = weighted(rng, COUNTRIES.map((entry) => [entry, entry.weight] as const))
    const block = index % 3
    const host = Math.floor(index / 3) + 1
    const octet = block === 0 ? 2 : block === 1 ? 100 : 113
    const prefix = block === 0 ? '192.0' : block === 1 ? '198.51' : '203.0'
    indicators.push(buildIndicator('ipv4', `${prefix}.${octet}.${host}`, country))
  }

  for (let index = 0; index < 32; index += 1) {
    const country = weighted(rng, COUNTRIES.map((entry) => [entry, entry.weight] as const))
    const groups = Array.from({ length: 6 }, () => hex(rng, 4))
    const value = `2001:db8:${groups.join(':')}`
    indicators.push(buildIndicator('ipv6', value, country))
  }

  const cidrs: readonly string[] = [
    '192.0.2.0/24',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '192.0.2.128/25',
    '198.51.100.0/26',
    '203.0.113.64/27',
    '2001:db8::/32',
    '2001:db8:1::/48',
  ]
  for (let index = 0; index < 18; index += 1) {
    const country = pick(rng, COUNTRIES)
    const base = cidrs[index]
    const value = base ?? `198.51.100.${index * 12}/28`
    indicators.push(buildIndicator('cidr', value, country))
  }

  const domainValues = new Set<string>()
  let domainIndex = 0
  while (domainValues.size < 220) {
    const word = pick(rng, DOMAIN_WORDS)
    const base = pick(rng, DOMAIN_BASES)
    const host = domainIndex % 4 === 0 ? `${base}.example` : `${word}.${base}.example`
    if (!domainValues.has(host)) domainValues.add(host)
    domainIndex += 1
  }
  for (const value of domainValues) {
    indicators.push(buildIndicator('domain', value, null))
  }

  const urlValues = new Set<string>()
  while (urlValues.size < 150) {
    const host = pick(rng, [...domainValues])
    const path = pick(rng, URL_PATHS)
    urlValues.add(`https://${host}/${path}`)
  }
  for (const value of urlValues) {
    indicators.push(buildIndicator('url', value, null))
  }

  const hashSpecs: ReadonlyArray<readonly [IocType, number, number]> = [
    ['md5', 50, 32],
    ['sha1', 32, 40],
    ['sha256', 48, 64],
  ]
  for (const [type, count, length] of hashSpecs) {
    for (let index = 0; index < count; index += 1) {
      indicators.push(buildIndicator(type, hex(rng, length), null))
    }
  }

  for (let index = 0; index < 30; index += 1) {
    indicators.push(buildIndicator('cve', `CVE-2026-${52000 + index}`, null))
  }

  // Cross-link related indicators within the same type group.
  const byType = new Map<IocType, Indicator[]>()
  for (const indicator of indicators) {
    const bucket = byType.get(indicator.type) ?? []
    bucket.push(indicator)
    byType.set(indicator.type, bucket)
  }
  for (const indicator of indicators) {
    const peers = byType.get(indicator.type) ?? []
    const related: string[] = []
    const target = Math.min(peers.length, 4)
    for (let attempt = 0; attempt < 3 && related.length < target; attempt += 1) {
      const peer = peers[Math.floor(rng() * peers.length)]
      if (peer && peer.value !== indicator.value && !related.includes(peer.value)) {
        related.push(peer.value)
      }
    }
    if (related.length > 0) indicator.related = related
  }

  return indicators
}

const INDICATORS = generateIndicators()
const LOOKUP_MAPS = new Map<IocType, Map<string, Indicator>>()

function lookupMap(type: IocType): Map<string, Indicator> {
  const cached = LOOKUP_MAPS.get(type)
  if (cached) return cached
  const map = new Map<string, Indicator>()
  for (const indicator of INDICATORS) {
    if (indicator.type === type) map.set(indicator.value, indicator)
  }
  LOOKUP_MAPS.set(type, map)
  return map
}

function buildSources(): IntelSourceInfo[] {
  return SOURCE_SEEDS.map((seed, index) => {
    const contributed = INDICATORS.filter((indicator) =>
      indicator.sources.some((source) => source.id === seed.id),
    ).length
    const lastRun = isoDaysAgo(between(rng, 0, 1.5))
    const source: IntelSourceInfo = {
      id: seed.id,
      name: seed.name,
      category: seed.category,
      homepage: seed.homepage,
      feedUrl: seed.homepage ? `${seed.homepage}/feed` : undefined,
      format: seed.format,
      language: seed.language,
      license: seed.license,
      licenseUrl:
        seed.license === 'CC0-1.0'
          ? 'https://creativecommons.org/publicdomain/zero/1.0/'
          : seed.license === 'MIT'
            ? 'https://opensource.org/license/mit'
            : seed.license === 'Apache-2.0'
              ? 'https://www.apache.org/licenses/LICENSE-2.0'
              : seed.license.startsWith('CC BY')
                ? 'https://creativecommons.org/licenses/by/4.0/'
                : undefined,
      attribution: seed.attribution,
      redistribute: seed.redistribute,
      enabled: seed.enabled,
      status: seed.status,
      lastRun: seed.enabled ? lastRun : undefined,
      lastSuccess: seed.status === 'ok' ? lastRun : isoDaysAgo(between(rng, 1, 4)),
      indicators: contributed,
      error: seed.error,
    }
    return source
  })
}

const SOURCES = buildSources()

function buildGeoStats(): GeoStats {
  const counts = new Map<string, number>()
  for (const indicator of INDICATORS) {
    const code = indicator.geo?.countryCode
    if (!code) continue
    counts.set(code, (counts.get(code) ?? 0) + 1)
  }
  const countries: GeoCountryStat[] = []
  for (const country of COUNTRIES) {
    const count = counts.get(country.code) ?? 0
    if (count === 0) continue
    countries.push({
      code: country.code,
      name: country.name,
      count,
      lat: country.lat,
      lon: country.lon,
    })
  }
  countries.sort((a, b) => b.count - a.count)
  return {
    schema: 1,
    generatedAt: GENERATED_AT,
    total: countries.reduce((sum, country) => sum + country.count, 0),
    countries,
  }
}

const GEO = buildGeoStats()

const BY_TYPE: Partial<Record<IocType, number>> = {}
const BY_CATEGORY: Partial<Record<ThreatCategory, number>> = {}
const BY_SEVERITY: Partial<Record<Severity, number>> = {}
const BY_COUNTRY: Record<string, number> = {}

for (const indicator of INDICATORS) {
  BY_TYPE[indicator.type] = (BY_TYPE[indicator.type] ?? 0) + 1
  BY_SEVERITY[indicator.severity] = (BY_SEVERITY[indicator.severity] ?? 0) + 1
  for (const category of indicator.categories) {
    BY_CATEGORY[category] = (BY_CATEGORY[category] ?? 0) + 1
  }
  const code = indicator.geo?.countryCode
  if (code) BY_COUNTRY[code] = (BY_COUNTRY[code] ?? 0) + 1
}

const BUCKETS: Partial<Record<IocType, number>> = {
  ipv4: 32,
  ipv6: 8,
  cidr: 8,
  domain: 32,
  url: 16,
  md5: 16,
  sha1: 8,
  sha256: 16,
  cve: 8,
}

export const DEMO_META: IntelMeta = {
  schema: 1,
  generatedAt: GENERATED_AT,
  buildId: BUILD_ID,
  counts: {
    indicators: INDICATORS.length,
    active: INDICATORS.filter((indicator) => indicator.status === 'active').length,
    byType: BY_TYPE,
    byCategory: BY_CATEGORY,
    bySeverity: BY_SEVERITY,
    byCountry: BY_COUNTRY,
    sources: SOURCES.length,
  },
  buckets: BUCKETS,
  feedPageSize: PAGE_SIZE,
  sources: SOURCES,
  geo: {
    provider: PROVIDER,
    license: 'CC BY 4.0',
    licenseUrl: 'https://creativecommons.org/licenses/by/4.0/',
    attribution: 'IP geolocation by DB-IP (https://db-ip.com) under CC BY 4.0.',
    updatedAt: GENERATED_AT,
    cityDb: true,
    asnDb: true,
  },
  license: LICENSE,
  attribution: [
    'Pig IOC aggregates public threat-intelligence feeds and republishes only data whose licence permits redistribution.',
    'Every indicator lists its contributing sources, licence and attribution; the full source catalogue is on the Sources page.',
    'IP geolocation by DB-IP (https://db-ip.com) under CC BY 4.0.',
  ],
}

export const DEMO_SOURCES: IntelSourceInfo[] = SOURCES
export const DEMO_GEO: GeoStats = GEO

/* -------------------------------------------------------------------------- */
/* Lookup and feed emulation                                                  */
/* -------------------------------------------------------------------------- */

export function demoLookup(type: IocType, value: string): Indicator | null {
  const indicator = lookupMap(type).get(value)
  return indicator ? { ...indicator } : null
}

export function demoBucketCount(type: IocType): number {
  return BUCKETS[type] ?? 0
}

const feedIndexCache = new Map<IocType, FeedIndex>()

export function demoFeedIndex(type: IocType): FeedIndex {
  const cached = feedIndexCache.get(type)
  if (cached) return cached
  const items = INDICATORS.filter((indicator) => indicator.type === type)
  const categories: Partial<Record<ThreatCategory, number>> = {}
  const sources: Record<string, number> = {}
  const countries: Record<string, number> = {}
  for (const indicator of items) {
    for (const category of indicator.categories) {
      categories[category] = (categories[category] ?? 0) + 1
    }
    for (const source of indicator.sources) {
      sources[source.id] = (sources[source.id] ?? 0) + 1
    }
    const code = indicator.geo?.countryCode
    if (code) countries[code] = (countries[code] ?? 0) + 1
  }
  const index: FeedIndex = {
    schema: 1,
    type,
    total: items.length,
    pages: Math.max(1, Math.ceil(items.length / PAGE_SIZE)),
    pageSize: PAGE_SIZE,
    generatedAt: GENERATED_AT,
    categories,
    sources,
    countries,
  }
  feedIndexCache.set(type, index)
  return index
}

export function demoFeedPage(type: IocType, page: number): FeedPage {
  const items = INDICATORS.filter((indicator) => indicator.type === type).sort(
    (a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen),
  )
  const start = Math.max(0, page) * PAGE_SIZE
  return {
    schema: 1,
    type,
    page: Math.max(0, page),
    pageSize: PAGE_SIZE,
    total: items.length,
    generatedAt: GENERATED_AT,
    items: items.slice(start, start + PAGE_SIZE).map((indicator) => ({ ...indicator })),
  }
}

/** Sample values used by the lookup empty state. */
export function demoLookupSamples(): string[] {
  const ip = demoFeedPage('ipv4', 0).items[0]
  const domain = demoFeedPage('domain', 0).items[0]
  const cve = demoFeedPage('cve', 0).items[0]
  return [ip?.value, domain?.value, cve?.value].filter(
    (value): value is string => typeof value === 'string' && value !== '',
  )
}
