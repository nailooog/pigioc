/**
 * Source reliability weights and scoring policy.
 *
 * `computeConfidence()`/`computeQuality()` in `scripts/lib/score.mjs` consume
 * these numbers. Seeds come from the source category plus a handful of
 * well-known per-source overrides; tweak freely without touching the pipeline.
 * See docs/METHODOLOGY.md for the scoring math.
 */

/** Base reliability (0-100) by frozen `SourceCategory`. */
export const CATEGORY_RELIABILITY = {
  government: 92,
  cert: 90,
  vendor: 82,
  research: 80,
  'open-ioc': 72,
  community: 58,
  wechat: 52,
}

/**
 * Per-source overrides. Keys are stable source ids from `sources/*.yaml`;
 * unknown ids fall back to their category weight.
 * @type {Record<string, number>}
 */
export const SOURCE_RELIABILITY = {
  // abuse.ch project feeds — curated, high signal-to-noise, CC0.
  'abusech-urlhaus-recent': 84,
  'abusech-feodo-ipblocklist': 88,
  'abusech-feodo-ipblocklist-json': 88,
  'abusech-threatfox-recent': 86,
  'abusech-sslbl-cert': 84,
  'abusech-sslbl-ip': 84,
  'abusech-malwarebazaar': 82,
  // Government / CERT catalogues.
  'cisa-kev': 96,
  'cisa-advisories': 94,
  'cisa-advisories-fixed': 94,
  'cert-eu-threat-intelligence': 91,
  'certfr-advisories': 89,
  'ncscuk-advisories': 93,
  'acsc-advisories': 90,
  // Community open lists.
  'ipsum-aggregator': 66,
  'malwarefilter-phishing-domains': 70,
  'malwarefilter-urlhaus-domains': 72,
  'tweetfeed-csv': 60,
  'tweetfeed-stix': 60,
  'tor-exit-nodes': 78,
  'openphish-public-feed': 70,
  'otx': 62,
}

/** Formats considered structured feeds (higher confidence than article scrapes). */
export const STRUCTURED_FORMATS = new Set([
  'txt',
  'hosts',
  'csv',
  'json',
  'stix',
  'misp',
  'api',
])

/** Default score thresholds used by the builder (documented in METHODOLOGY). */
export const SCORE_DEFAULTS = {
  /** Drop indicators below this overall quality score. */
  minQuality: 12,
  /** Drop indicators below this confidence score. */
  minConfidence: 5,
  /** Per-type time-to-live used for status expiry. */
  ttlDays: {
    ipv4: 30,
    ipv6: 30,
    domain: 90,
    url: 30,
    md5: 365,
    sha1: 365,
    sha256: 365,
    cve: 365,
    cidr: 90,
  },
}

/**
 * Resolve the reliability weight for one source.
 * @param {{id?: string, category?: string, reliability?: number}} source
 * @returns {number} 0-100
 */
export function resolveSourceWeight(source) {
  if (!source) return 50
  if (Number.isFinite(source.reliability)) return clampWeight(source.reliability)
  if (source.id && Number.isFinite(SOURCE_RELIABILITY[source.id])) return clampWeight(SOURCE_RELIABILITY[source.id])
  if (source.category && Number.isFinite(CATEGORY_RELIABILITY[source.category])) {
    return clampWeight(CATEGORY_RELIABILITY[source.category])
  }
  return 50
}

function clampWeight(value) {
  return Math.min(100, Math.max(0, value))
}

/**
 * Return the format of a source by id from a source catalog Map.
 * @param {Map<string, object>} catalog
 * @param {string} id
 */
export function sourceFormat(catalog, id) {
  return catalog?.get(id)?.format ?? null
}

/** Default scoring configuration bundle. */
export const DEFAULT_SCORING_CONFIG = {
  sourceReliability: SOURCE_RELIABILITY,
  categoryReliability: CATEGORY_RELIABILITY,
  structuredFormats: STRUCTURED_FORMATS,
  thresholds: SCORE_DEFAULTS,
}
