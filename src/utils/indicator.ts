/**
 * Indicator parsing helpers used by the lookup and feed surfaces.
 *
 * The server dataset is the source of truth: this module reproduces the
 * documented canonicalization closely enough that pasted or defanged values
 * resolve to the same shard key, and it never overrides stored data.
 */
import type {
  Indicator,
  IocStatus,
  IocType,
  SourceCategory,
  Severity,
  ThreatCategory,
} from '@/types'

/* -------------------------------------------------------------------------- */
/* Static vocabularies                                                        */
/* -------------------------------------------------------------------------- */

export const IOC_TYPES: readonly IocType[] = [
  'ipv4',
  'ipv6',
  'cidr',
  'domain',
  'url',
  'md5',
  'sha1',
  'sha256',
  'cve',
]

export const HASH_TYPES: readonly IocType[] = ['md5', 'sha1', 'sha256']

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

export const IOC_STATUSES: readonly IocStatus[] = ['active', 'expired', 'whitelisted']

export const THREAT_CATEGORIES: readonly ThreatCategory[] = [
  'c2',
  'malware',
  'malware-distribution',
  'phishing',
  'botnet',
  'scanner',
  'spam',
  'tor',
  'proxy',
  'ransomware',
  'exploit',
  'apt',
  'bruteforce',
  'suspicious',
  'other',
]

export const SOURCE_CATEGORIES: readonly SourceCategory[] = [
  'open-ioc',
  'cert',
  'government',
  'vendor',
  'community',
  'wechat',
  'research',
]

export function isHashType(type: IocType): boolean {
  return type === 'md5' || type === 'sha1' || type === 'sha256'
}

export function isIpType(type: IocType): boolean {
  return type === 'ipv4' || type === 'ipv6' || type === 'cidr'
}

/* -------------------------------------------------------------------------- */
/* Feed groups                                                                */
/* -------------------------------------------------------------------------- */

export type FeedGroupId = 'ip' | 'domain' | 'url' | 'hash' | 'cve'

export interface FeedGroup {
  id: FeedGroupId
  types: readonly IocType[]
}

/** Browse tabs map to one or more published feed types. */
export const FEED_GROUPS: readonly FeedGroup[] = [
  { id: 'ip', types: ['ipv4', 'ipv6', 'cidr'] },
  { id: 'domain', types: ['domain'] },
  { id: 'url', types: ['url'] },
  { id: 'hash', types: ['md5', 'sha1', 'sha256'] },
  { id: 'cve', types: ['cve'] },
]

export function feedGroup(id: string | null | undefined): FeedGroup {
  return FEED_GROUPS.find((group) => group.id === id) ?? FEED_GROUPS[0]!
}

export function groupIdForType(type: IocType): FeedGroupId {
  for (const group of FEED_GROUPS) {
    if (group.types.includes(type)) return group.id
  }
  return 'ip'
}

/* -------------------------------------------------------------------------- */
/* Defanging                                                                  */
/* -------------------------------------------------------------------------- */

const DEFANG_TOKENS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.'],
  [/\[:\]|\(:\)|\{:\}|\[colon\]/gi, ':'],
  [/\[\/\]|\(\/\)|\{\/\}|\[slash\]/gi, '/'],
  [/\[@\]|\(@\)|\[at\]|\(at\)/gi, '@'],
  [/hxxps/gi, 'https'],
  [/hxxp/gi, 'http'],
]

/** Restore a defanged value into a usable one. */
export function refang(raw: string): string {
  let value = raw.trim()
  for (const [pattern, replacement] of DEFANG_TOKENS) {
    value = value.replace(pattern, replacement)
  }
  return value.trim()
}

/** Defang a canonical indicator for safe display. */
export function defang(value: string, type: IocType): string {
  switch (type) {
    case 'ipv4':
    case 'cidr':
    case 'domain':
      return value.replaceAll('.', '[.]')
    case 'ipv6':
      return value.replaceAll(':', '[:]')
    case 'url':
      return value
        .replace(/^http(s?):\/\//i, (_match, secure: string) => `hxxp${secure === 's' ? 's' : ''}://`)
        .replaceAll('.', '[.]')
    default:
      return value
  }
}

/* -------------------------------------------------------------------------- */
/* Canonicalization                                                           */
/* -------------------------------------------------------------------------- */

const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/
const HASH_PATTERNS: ReadonlyArray<readonly [RegExp, IocType]> = [
  [/^[a-f0-9]{32}$/i, 'md5'],
  [/^[a-f0-9]{40}$/i, 'sha1'],
  [/^[a-f0-9]{64}$/i, 'sha256'],
]
const CVE_PATTERN = /^cve-(\d{4})-(\d{4,})$/i
const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i
const SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i

export function canonicalIpv4(value: string): string | null {
  if (!IPV4_PATTERN.test(value)) return null
  const parts = value.split('.')
  let canonical = ''
  for (const part of parts) {
    const octet = Number(part)
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null
    canonical += (canonical === '' ? '' : '.') + String(octet)
  }
  return canonical
}

export function canonicalIpv6(value: string): string | null {
  const candidate = value.trim()
  if (!/^[0-9a-f:.]+$/i.test(candidate) || !candidate.includes(':')) return null
  try {
    const url = new URL(`http://[${candidate}]/`)
    const hostname = url.hostname
    if (!hostname.startsWith('[') || !hostname.endsWith(']')) return null
    return hostname.slice(1, -1)
  } catch {
    return null
  }
}

export function canonicalCidr(value: string): string | null {
  const slash = value.lastIndexOf('/')
  if (slash <= 0) return null
  const base = value.slice(0, slash)
  const prefixText = value.slice(slash + 1)
  if (!/^\d{1,3}$/.test(prefixText)) return null
  const prefix = Number(prefixText)
  const ipv4 = canonicalIpv4(base)
  if (ipv4) return prefix >= 0 && prefix <= 32 ? `${ipv4}/${prefix}` : null
  const ipv6 = canonicalIpv6(base)
  if (ipv6) return prefix >= 0 && prefix <= 128 ? `${ipv6}/${prefix}` : null
  return null
}

export function canonicalDomain(value: string): string | null {
  let host = value.trim().replace(/\.+$/, '').toLowerCase()
  if (host === '' || host.length > 253) return null
  if (host.includes(' ') || host.includes('/') || host.includes('@')) return null
  try {
    host = new URL(`http://${host}`).hostname
  } catch {
    return null
  }
  host = host.replace(/\.+$/, '')
  const labels = host.split('.')
  if (labels.length < 2) return null
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return null
    if (!DOMAIN_LABEL_PATTERN.test(label)) return null
  }
  const tld = labels[labels.length - 1] ?? ''
  if (/^\d+$/.test(tld)) return null
  return host
}

/** Canonicalize an http(s) URL, adding a scheme when the input omits one. */
export function canonicalUrl(value: string): string | null {
  let input = value.trim()
  if (input.startsWith('//')) input = `https:${input}`
  if (!SCHEME_PATTERN.test(input)) input = `https://${input}`
  let url: URL
  try {
    url = new URL(input)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (url.hostname.length === 0) return null
  // The pipeline stores the URL exactly as the WHATWG parser serializes it
  // (host lowercased/punycoded, default port removed, root path kept as "/").
  return url.href
}

export function canonicalCve(value: string): string | null {
  const match = CVE_PATTERN.exec(value.trim())
  if (!match) return null
  return `CVE-${match[1]}-${match[2]}`
}

export function canonicalHash(value: string): { value: string; type: IocType } | null {
  for (const [pattern, type] of HASH_PATTERNS) {
    if (pattern.test(value)) return { value: value.toLowerCase(), type }
  }
  return null
}

export type NormalizationNote = 'defanged' | 'scheme' | 'normalized'

export interface NormalizedValue {
  /** Canonical value used as the shard key. */
  value: string
  type: IocType
  /** Differences from the raw input worth surfacing in the UI. */
  notes: NormalizationNote[]
}

export type NormalizationResult =
  | ({ ok: true } & NormalizedValue)
  | { ok: false; reason: 'empty' | 'unsupported-scheme' | 'unrecognized' }

export function normalizeInput(raw: string): NormalizationResult {
  const trimmed = raw.trim()
  if (trimmed === '') return { ok: false, reason: 'empty' }

  const refanged = refang(trimmed)
  const notes: NormalizationNote[] = []
  if (refanged !== trimmed) notes.push('defanged')
  const value = refanged.trim()
  if (value === '') return { ok: false, reason: 'empty' }

  const cve = canonicalCve(value)
  if (cve) return { ok: true, value: cve, type: 'cve', notes }

  const hash = canonicalHash(value)
  if (hash) return { ok: true, value: hash.value, type: hash.type, notes }

  if (SCHEME_PATTERN.test(value)) {
    const scheme = value.slice(0, value.indexOf(':')).toLowerCase()
    const url = canonicalUrl(value)
    if (!url) {
      return {
        ok: false,
        reason: scheme === 'http' || scheme === 'https' ? 'unrecognized' : 'unsupported-scheme',
      }
    }
    if (!SCHEME_PATTERN.test(trimmed)) notes.push('scheme')
    return { ok: true, value: url, type: 'url', notes }
  }

  const ipv4 = canonicalIpv4(value)
  if (ipv4) return { ok: true, value: ipv4, type: 'ipv4', notes }

  if (value.includes(':')) {
    const ipv6 = canonicalIpv6(value)
    if (ipv6) return { ok: true, value: ipv6, type: 'ipv6', notes }
  }

  if (value.includes('/')) {
    const cidr = canonicalCidr(value)
    if (cidr) {
      const bits = cidr.includes(':') ? '128' : '32'
      const prefix = Number(cidr.slice(cidr.lastIndexOf('/') + 1))
      if (prefix <= Number(bits)) return { ok: true, value: cidr, type: 'cidr', notes }
    }
    const url = canonicalUrl(value)
    if (url) {
      notes.push('scheme')
      return { ok: true, value: url, type: 'url', notes }
    }
    return { ok: false, reason: 'unrecognized' }
  }

  if (/:\d{1,5}$/.test(value)) {
    const url = canonicalUrl(value)
    if (url) {
      notes.push('scheme')
      return { ok: true, value: url, type: 'url', notes }
    }
  }

  const domain = canonicalDomain(value)
  if (domain) {
    if (domain !== value) notes.push('normalized')
    return { ok: true, value: domain, type: 'domain', notes }
  }

  return { ok: false, reason: 'unrecognized' }
}

/** Best-effort type preview for live input hints (never throws). */
export function previewType(raw: string): IocType | null {
  const result = normalizeInput(raw)
  return result.ok ? result.type : null
}

/* -------------------------------------------------------------------------- */
/* Filtering and sorting                                                      */
/* -------------------------------------------------------------------------- */

export interface IndicatorFilters {
  category: ThreatCategory | ''
  country: string
  source: string
  severity: Severity | ''
  activeOnly: boolean
  query: string
}

export const EMPTY_FILTERS: IndicatorFilters = {
  category: '',
  country: '',
  source: '',
  severity: '',
  activeOnly: true,
  query: '',
}

export function hasActiveFilters(filters: IndicatorFilters): boolean {
  return (
    filters.category !== '' ||
    filters.country !== '' ||
    filters.source !== '' ||
    filters.severity !== '' ||
    !filters.activeOnly ||
    filters.query.trim() !== ''
  )
}

export function matchesFilters(indicator: Indicator, filters: IndicatorFilters): boolean {
  if (filters.category !== '' && !indicator.categories.includes(filters.category)) return false
  if (filters.severity !== '' && indicator.severity !== filters.severity) return false
  if (filters.activeOnly && indicator.status !== 'active') return false
  if (filters.country !== '') {
    const code = (indicator.geo?.countryCode ?? indicator.asn?.countryCode ?? '').toUpperCase()
    if (code !== filters.country.toUpperCase()) return false
  }
  if (filters.source !== '' && !indicator.sources.some((source) => source.id === filters.source)) {
    return false
  }
  const query = filters.query.trim().toLowerCase()
  if (query !== '') {
    const haystack = [
      indicator.value,
      indicator.defanged ?? '',
      indicator.family ?? '',
      ...indicator.tags,
      ...indicator.cves ?? [],
      ...indicator.sources.map((source) => `${source.id} ${source.name ?? ''}`),
    ]
      .join('\n')
      .toLowerCase()
    if (!haystack.includes(query)) return false
  }
  return true
}

export function filterIndicators(items: readonly Indicator[], filters: IndicatorFilters): Indicator[] {
  return items.filter((indicator) => matchesFilters(indicator, filters))
}

export type FeedSort = 'lastSeen' | 'severity' | 'confidence'

function timestamp(value: string): number {
  const time = new Date(value).getTime()
  return Number.isFinite(time) ? time : 0
}

export function sortIndicators(items: readonly Indicator[], sort: FeedSort): Indicator[] {
  const sorted = [...items]
  if (sort === 'severity') {
    sorted.sort((a, b) => {
      const rank = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
      return rank !== 0 ? rank : timestamp(b.lastSeen) - timestamp(a.lastSeen)
    })
  } else if (sort === 'confidence') {
    sorted.sort((a, b) => b.confidence - a.confidence || timestamp(b.lastSeen) - timestamp(a.lastSeen))
  } else {
    sorted.sort((a, b) => timestamp(b.lastSeen) - timestamp(a.lastSeen))
  }
  return sorted
}

/** Prefer the stored defanged form; fall back to a client-side transform. */
export function displayDefanged(indicator: Indicator): string {
  return indicator.defanged ?? defang(indicator.value, indicator.type)
}
