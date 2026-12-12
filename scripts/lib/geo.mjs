/**
 * Geo/ASN enrichment for canonical indicators.
 *
 * IP indicators are enriched from the offline DB-IP Lite City + ASN databases.
 * Domain and URL indicators can optionally be geo-enriched by resolving their
 * A/AAAA records (bounded and off by default; `--resolve-domains` in the
 * builder). All lookups are cached in-memory, databases are opened once and
 * every failure mode degrades to "no geo" instead of failing the build.
 */
import dns from 'node:dns/promises'
import { openGeoReaders, lookupIp, GEO_ATTRIBUTION, GEO_LICENSE, GEO_PROVIDER } from './geo-db.mjs'

/** Concurrency used while resolving domains. */
const DEFAULT_RESOLVE_CONCURRENCY = 8
/** Per-domain DNS timeout in milliseconds. */
const DEFAULT_RESOLVE_TIMEOUT_MS = 3000

/**
 * Create a geo enricher.
 *
 * @param {{
 *   geoDir?: string,
 *   requireGeo?: boolean,
 *   resolveDomains?: boolean,
 *   domainLimit?: number,
 *   concurrency?: number,
 *   timeoutMs?: number,
 *   resolver?: {resolve4(host: string): Promise<string[]>, resolve6(host: string): Promise<string[]>},
 *   readers?: {city?: object|null, asn?: object|null},
 *   precomputedGeo?: Record<string, {geo?: object, asn?: object}>,
 * }} [options]
 * @returns {{
 *   init(): Promise<{available: boolean, warnings: string[]}>,
 *   enrichIndicator(indicator: object): Promise<object>,
 *   enrichAll(indicators: object[]): Promise<object[]>,
 *   stats(): object,
 *   geoInfo(): object,
 *   close(): void,
 * }}
 */
export function createGeoEnricher(options = {}) {
  const geoDir = options.geoDir ?? '.geo-cache'
  const requireGeo = Boolean(options.requireGeo)
  const resolveDomains = Boolean(options.resolveDomains)
  const domainLimit = Math.max(0, Number(options.domainLimit ?? 500))
  const concurrency = Math.max(1, Number(options.concurrency ?? DEFAULT_RESOLVE_CONCURRENCY))
  const timeoutMs = Math.max(100, Number(options.timeoutMs ?? DEFAULT_RESOLVE_TIMEOUT_MS))
  const resolver = options.resolver ?? dns
  // Pre-computed enrichment map (used by the deterministic committed seed so it
  // does not depend on a 130 MiB geo database being present).
  const precomputedGeo = options.precomputedGeo ?? null
  const precomputedUpdatedAt = options.precomputedUpdatedAt ?? null

  let readers = null
  let initialized = false
  let available = false
  let warnings = []
  let metadata = null
  const ipCache = new Map()
  const domainCache = new Map()
  const domainQueue = []
  const stats = {
    ipsSeen: 0,
    ipsGeolocated: 0,
    ipsWithAsn: 0,
    domainsSeen: 0,
    domainsAttempted: 0,
    domainsResolved: 0,
    domainsGeolocated: 0,
    lookupErrors: 0,
    dnsErrors: 0,
  }

  async function init() {
    if (initialized) return { available, warnings }
    initialized = true
    if (precomputedGeo && Object.keys(precomputedGeo).length > 0) {
      available = true
      metadata = null
      readers = null
      return { available, warnings }
    }
    if (options.readers) {
      readers = options.readers
      available = Boolean(readers.city)
      metadata = null
      return { available, warnings }
    }
    try {
      const opened = openGeoReaders(geoDir, { requireGeo })
      readers = opened
      available = opened.available
      metadata = opened.metadata
      warnings = opened.warnings
    } catch (error) {
      if (requireGeo) throw error
      warnings = [error.message]
      readers = null
      available = false
    }
    return { available, warnings }
  }

  function databaseDate(value) {
    if (value === undefined || value === null) return undefined
    if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.toISOString() : undefined
    if (typeof value === 'number' && Number.isFinite(value)) return new Date(value * 1000).toISOString()
    if (typeof value === 'string') {
      const date = new Date(value)
      return Number.isFinite(date.getTime()) ? date.toISOString() : undefined
    }
    return undefined
  }

  function geoInfo() {
    if (!metadata) {
      const info = {
        provider: GEO_PROVIDER,
        license: GEO_LICENSE.name,
        licenseUrl: GEO_LICENSE.url,
        attribution: GEO_ATTRIBUTION,
        cityDb: available,
        asnDb: Boolean(readers?.asn) || Boolean(precomputedGeo && Object.values(precomputedGeo).some((entry) => entry.asn)),
      }
      if (precomputedUpdatedAt) info.updatedAt = precomputedUpdatedAt
      return info
    }
    const updatedAt =
      databaseDate(metadata.updatedAt) ??
      databaseDate(metadata.downloadedAt) ??
      databaseDate(metadata.databases?.city?.downloadedAt) ??
      databaseDate(metadata.databases?.asn?.downloadedAt) ??
      databaseDate(metadata.databases?.city?.buildEpoch) ??
      databaseDate(metadata.databases?.asn?.buildEpoch)
    return {
      provider: metadata.provider ?? GEO_PROVIDER,
      license: metadata.license?.name ?? GEO_LICENSE.name,
      licenseUrl: metadata.license?.url ?? GEO_LICENSE.url,
      attribution: metadata.attribution ?? GEO_ATTRIBUTION,
      updatedAt,
      cityDb: Boolean(metadata.databases?.city || available),
      asnDb: Boolean(metadata.databases?.asn || readers?.asn),
    }
  }

  /** Enrich a single canonical IP literal. */
  function enrichIp(ip, indicator) {
    if (!available) return indicator
    stats.ipsSeen += 1
    const cached = ipCache.get(ip)
    let result
    if (cached) {
      result = cached
    } else if (precomputedGeo) {
      const entry = precomputedGeo[ip] ?? {}
      result = { geo: entry.geo ?? null, asn: entry.asn ?? null }
    } else {
      result = lookupIp(ip, readers)
    }
    if (!cached) ipCache.set(ip, result)
    if (result.geo) {
      indicator.geo = result.geo
      stats.ipsGeolocated += 1
    }
    if (result.asn) {
      indicator.asn = result.asn
      stats.ipsWithAsn += 1
    }
    return indicator
  }

  function hostOfUrl(value) {
    try {
      return new URL(value).hostname.replace(/^\[|\]$/g, '')
    } catch {
      return null
    }
  }

  function isIpLiteral(host) {
    return typeof host === 'string' && (host.includes(':') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host))
  }

  /** Resolve a domain/URL host to one IP, bounded by timeout. */
  async function resolveHost(host) {
    if (domainCache.has(host)) return domainCache.get(host)
    if (stats.domainsAttempted >= domainLimit) {
      domainCache.set(host, null)
      return null
    }
    stats.domainsAttempted += 1
    let result = null
    try {
      const addresses = await Promise.race([
        resolver.resolve4(host),
        new Promise((resolve) => setTimeout(() => resolve([]), timeoutMs)),
      ])
      const first = Array.isArray(addresses) ? addresses[0] : null
      if (first) result = first
    } catch {
      stats.dnsErrors += 1
    }
    if (!result) {
      try {
        const addresses = await Promise.race([
          resolver.resolve6(host),
          new Promise((resolve) => setTimeout(() => resolve([]), timeoutMs)),
        ])
        const first = Array.isArray(addresses) ? addresses[0] : null
        if (first) result = first
      } catch {
        stats.dnsErrors += 1
      }
    }
    domainCache.set(host, result)
    if (result) stats.domainsResolved += 1
    return result
  }

  /** Enrich one indicator (mutates and returns it). */
  async function enrichIndicator(indicator) {
    if (!indicator || typeof indicator !== 'object') return indicator
    if (indicator.type === 'ipv4' || indicator.type === 'ipv6') {
      return enrichIp(indicator.value, indicator)
    }
    if (!resolveDomains || precomputedGeo) return indicator
    if (indicator.type !== 'domain' && indicator.type !== 'url') return indicator
    stats.domainsSeen += 1
    const host = indicator.type === 'url' ? hostOfUrl(indicator.value) : indicator.value
    if (!host || isIpLiteral(host)) return indicator
    if (domainQueue.length >= domainLimit && !domainCache.has(host)) return indicator
    const resolved = await resolveHost(host)
    if (!resolved) return indicator
    const result = lookupIp(resolved, readers)
    if (result.geo) {
      indicator.geo = result.geo
      stats.domainsGeolocated += 1
    }
    if (result.asn) indicator.asn = result.asn
    return indicator
  }

  /** Enrich an array with bounded concurrency. */
  async function enrichAll(indicators) {
    const results = new Array(indicators.length)
    let index = 0
    async function worker() {
      while (index < indicators.length) {
        const current = index++
        results[current] = await enrichIndicator(indicators[current])
      }
    }
    const workers = new Array(Math.min(concurrency, Math.max(1, indicators.length)))
      .fill(0)
      .map(() => worker())
    await Promise.all(workers)
    return results
  }

  function statsSnapshot() {
    return {
      available,
      cityDb: Boolean(readers?.city),
      asnDb: Boolean(readers?.asn),
      attribution: geoInfo().attribution,
      ...stats,
      countries: new Set(),
    }
  }

  function close() {
    readers?.close?.()
  }

  return { init, enrichIndicator, enrichAll, stats: statsSnapshot, geoInfo, close }
}

/** Default geo enrichment flags (documented in docs/METHODOLOGY.md). */
export const GEO_DEFAULTS = {
  resolveDomains: false,
  domainLimit: 500,
  concurrency: DEFAULT_RESOLVE_CONCURRENCY,
  timeoutMs: DEFAULT_RESOLVE_TIMEOUT_MS,
}
