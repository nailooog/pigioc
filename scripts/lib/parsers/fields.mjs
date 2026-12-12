/**
 * Shared record construction for structured feeds (CSV/JSON/API/MISP/STIX).
 *
 * Turns source-provided fields into the crawler's intermediate record shape
 * `{value, type, categories, tags, family, cves, context, firstSeen, lastSeen,
 * confidenceHint, feedUrl}`. `run.mjs` later converts these into
 * `RawObservation` objects (adding source identity, observedAt and caps).
 */

import {
  classifyContext,
  normalizeValue,
  toIsoDate,
  toList,
  truncateContext,
} from '../extract.mjs'

/** Map source-provided category labels to the platform's threat taxonomy. */
const CATEGORY_VALUE_RULES = [
  [/ransom/i, 'ransomware'],
  [/\b(?:c2|c&c|cnc|command[- ]and[- ]control|botnet_cc|cc_skimming)\b/i, 'c2'],
  [/phish|credential|scam/i, 'phishing'],
  [/\bapt\b|state[- ]sponsored|espionage/i, 'apt'],
  [/botnet|booter|ddos/i, 'botnet'],
  [/spam|junk/i, 'spam'],
  [/\btor\b|onion/i, 'tor'],
  [/proxy/i, 'proxy'],
  [/brute|credential[- ]stuffing|ssh_attack/i, 'bruteforce'],
  [/scanner|scanning/i, 'scanner'],
  [/exploit|vulnerab|\brce\b|0day|zero[- ]day/i, 'exploit'],
  [/malware[_-]?distribution|payload[_-]?delivery|malware_download|dropper|loader/i, 'malware-distribution'],
  [/malware|trojan|backdoor|stealer|spyware|worm|rat\b/i, 'malware'],
  [/suspicious|unknown|other/i, 'suspicious'],
]

/**
 * Map free-form category/threat text to threat categories.
 * @param {string} text
 * @returns {string[]}
 */
export function mapCategoryText(text) {
  if (typeof text !== 'string' || text.length === 0) return []
  const categories = []
  for (const [pattern, category] of CATEGORY_VALUE_RULES) {
    if (pattern.test(text) && !categories.includes(category)) categories.push(category)
  }
  return categories
}

/**
 * Map a source-provided IOC type label (e.g. ThreatFox `ip:port`,
 * MISP `ip-dst`, STIX `domain-name`) to an indicator type hint.
 *
 * @param {string} value
 * @returns {string|undefined}
 */
export function mapTypeHint(value) {
  if (typeof value !== 'string') return undefined
  const normalized = value.trim().toLowerCase()
  if (normalized.length === 0) return undefined
  if (/^sha256|sha-256/.test(normalized)) return 'sha256'
  if (/^sha1|sha-1/.test(normalized)) return 'sha1'
  if (/^md5/.test(normalized)) return 'md5'
  if (/^cve/.test(normalized)) return 'cve'
  if (/^url|^uri|^link/.test(normalized)) return 'url'
  if (/^domain|^hostname|^fqdn/.test(normalized)) return 'domain'
  if (/^ipv6|^ip6|ip-src6|ip-dst6/.test(normalized)) return 'ipv6'
  if (/^ip[:_-]?(?:port|src|dst)?/.test(normalized) || /^address|^ip$/.test(normalized)) return 'ipv4'
  if (/^cidr|^netblock/.test(normalized)) return 'cidr'
  return undefined
}

/**
 * Strip an optional port from an `ip:port` / `host:port` value.
 * @param {string} value
 * @returns {{value: string, port?: number}}
 */
export function stripPort(value) {
  const match = /^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/.exec(value)
  if (match) return { value: match[1], port: Number(match[2]) }
  const simple = /^([^:\s]+):(\d{1,5})$/.exec(value)
  if (simple && /\d+\.\d+\.\d+\.\d+/.test(simple[1])) return { value: simple[1], port: Number(simple[2]) }
  return { value }
}

/** Clamp a numeric confidence value into 0–100. */
export function clampConfidence(value) {
  const numeric = typeof value === 'number' ? value : Number(String(value ?? '').trim())
  if (!Number.isFinite(numeric)) return undefined
  return Math.max(0, Math.min(100, Math.round(numeric)))
}

/**
 * Build one intermediate record from structured fields.
 *
 * @param {object} input
 * @param {string} input.rawValue raw indicator text (may be defanged / ip:port)
 * @param {string} [input.typeHint] source-provided type hint
 * @param {string} [input.categoryText] source category/threat text
 * @param {string} [input.context] free-text context
 * @param {string} [input.family]
 * @param {string|string[]} [input.tags]
 * @param {string|string[]} [input.cves]
 * @param {string} [input.firstSeen]
 * @param {string} [input.lastSeen]
 * @param {string|number} [input.confidence]
 * @param {string} [input.feedUrl]
 * @param {string[]} [input.sourceTags]
 * @returns {object|null}
 */
export function buildRecord(input) {
  const {
    rawValue,
    typeHint,
    categoryText = '',
    context = '',
    family,
    tags,
    cves,
    firstSeen,
    lastSeen,
    confidence,
    feedUrl,
    sourceTags = [],
  } = input
  if (typeof rawValue !== 'string') return null
  let candidate = rawValue.trim()
  if (candidate.length === 0 || candidate.length > 4096) return null
  let normalized = normalizeValue(candidate, { type: typeHint })
  let port
  if (!normalized) {
    const stripped = stripPort(candidate)
    if (stripped.value !== candidate) {
      normalized = normalizeValue(stripped.value, { type: typeHint })
      port = stripped.port
      if (normalized) candidate = stripped.value
    }
  }
  if (!normalized) return null

  const combinedContext = [context, categoryText, family].filter((part) => typeof part === 'string' && part.length > 0).join(' — ')
  const classification = classifyContext(combinedContext, { sourceTags })
  const categories = new Set([...mapCategoryText(categoryText), ...classification.categories])
  // `['other']` from classification is a poor fit when the source told us
  // something concrete; it is kept only when nothing else is known.
  if (categories.size > 1) categories.delete('other')

  const tagSet = new Set([...(sourceTags ?? []), ...classification.tags])
  for (const tag of toList(tags)) tagSet.add(tag.toLowerCase())
  for (const category of categories) {
    if (category !== 'other') tagSet.add(category)
  }

  const cveSet = new Set([...classification.cves, ...toList(cves).map((item) => item.toUpperCase())])
  const record = {
    value: candidate,
    type: normalized.type,
    categories: [...categories],
    tags: [...tagSet],
    context: truncateContext(combinedContext, 300),
    cves: [...cveSet],
    family: family && family.trim().length > 0 ? family.trim().slice(0, 80) : classification.family,
  }
  const first = toIsoDate(firstSeen)
  const last = toIsoDate(lastSeen)
  if (first) record.firstSeen = first
  if (last) record.lastSeen = last
  const hint = clampConfidence(confidence)
  if (hint !== undefined) record.confidenceHint = hint
  if (port !== undefined) record.port = port
  if (feedUrl) record.feedUrl = feedUrl
  return record
}

/**
 * Resolve a dotted path inside an object. Supports plain keys only; used for
 * values inside a single item (the item list itself is resolved by the JSON
 * parser's `itemsPath` logic).
 *
 * @param {unknown} object
 * @param {string} path
 * @returns {unknown}
 */
export function getPath(object, path) {
  if (typeof path !== 'string' || path.length === 0) return undefined
  if (path === '$' || path === '.') return object
  let current = object
  for (const segment of path.replace(/^\$\.?/, '').split('.')) {
    if (current === null || current === undefined) return undefined
    if (Array.isArray(current)) {
      const index = Number(segment)
      if (Number.isInteger(index)) current = current[index]
      else return undefined
    } else if (typeof current === 'object') {
      current = current[segment]
    } else {
      return undefined
    }
  }
  return current
}

/**
 * Turn a generic object item into records using a field mapping, with
 * heuristics when the mapping is absent or incomplete.
 *
 * @param {object} item
 * @param {object} [fields] field mapping (`value`, `type`, `category`, …)
 * @param {object} [options]
 * @param {string[]} [options.sourceTags]
 * @param {string} [options.feedUrl]
 * @param {boolean} [options.arraySeparated]
 * @returns {object[]}
 */
export function recordsFromObject(item, fields = {}, options = {}) {
  if (item === null || item === undefined) return []
  if (typeof item === 'string' || typeof item === 'number') {
    return recordsFromValue(String(item), fields, options)
  }
  if (Array.isArray(item)) {
    return item.flatMap((entry) => recordsFromObject(entry, fields, options))
  }
  if (typeof item !== 'object') return []

  const pick = (key) => {
    const path = fields[key]
    if (typeof path === 'string') return getPath(item, path)
    return undefined
  }

  const rawValues = pick('value')
  const typeHint = mapTypeHint(pick('type')) ?? mapTypeHint(item.ioc_type) ?? mapTypeHint(item.type)
  const categoryText = toList(pick('category')).join(' ') || toList(pick('categories')).join(' ')
  const context = toList(pick('context')).join(' ') || ''
  const family = pick('family')
  const tags = pick('tags')
  const firstSeen = pick('firstSeen')
  const lastSeen = pick('lastSeen')
  const confidence = pick('confidence')

  const values = toList(rawValues)
  if (values.length > 0) {
    const records = []
    for (const rawValue of values) {
      const record = buildRecord({
        rawValue,
        typeHint,
        categoryText,
        context,
        family: typeof family === 'string' ? family : undefined,
        tags,
        firstSeen,
        lastSeen,
        confidence,
        feedUrl: options.feedUrl,
        sourceTags: options.sourceTags,
      })
      if (record) records.push(record)
    }
    if (records.length > 0) return records
  }
  return legacyHeuristic(item, options, typeHint)
}

/** Field-name aliases used when a source does not declare a mapping. */
const VALUE_ALIASES = [
  'ioc', 'indicator', 'value', 'ip', 'ip_address', 'ipaddress', 'ipAddress', 'ip-dst', 'ip-src',
  'domain', 'hostname', 'host', 'fqdn', 'url', 'uri', 'sha256_hash', 'sha256', 'sha1',
  'sha1_hash', 'md5_hash', 'md5', 'cve', 'cveID', 'cve_id', 'indicator_value',
]
const CONTEXT_ALIASES = ['info', 'comment', 'description', 'details', 'title', 'name', 'summary', 'threat_type_desc']
const CATEGORY_ALIASES = ['threat_type', 'category', 'malware', 'malware_printable', 'type', 'classification', 'vulnerabilityName']
const FAMILY_ALIASES = ['malware_printable', 'malware', 'family', 'malware_family', 'malware_name']
const FIRST_SEEN_ALIASES = ['first_seen', 'firstSeen', 'date_added', 'dateAdded', 'created', 'timestamp', 'listingdate', 'published']
const LAST_SEEN_ALIASES = ['last_seen', 'lastSeen', 'modified', 'updated', 'last_online']
const CONFIDENCE_ALIASES = ['confidence_level', 'confidence', 'score', 'confidenceLevel']
const TAG_ALIASES = ['tags', 'tag', 'labels']

function firstDefined(object, keys) {
  for (const key of keys) {
    const value = object[key]
    if (value !== undefined && value !== null && value !== '') return value
  }
  return undefined
}

/**
 * Recursive heuristic extraction for JSON/API objects without an explicit
 * field mapping. Picks the first plausible value field and pulls context from
 * well-known keys; never recurses into deeply nested subtrees (bounded depth).
 *
 * @param {object} item
 * @param {object} [options]
 * @param {string} [typeHint]
 * @param {number} [depth]
 * @returns {object[]}
 */
export function legacyHeuristic(item, options = {}, typeHint = undefined, depth = 0) {
  if (item === null || item === undefined || depth > 3) return []
  if (typeof item === 'string' || typeof item === 'number') {
    return recordsFromValue(String(item), {}, options)
  }
  if (Array.isArray(item)) {
    return item.flatMap((entry) => legacyHeuristic(entry, options, typeHint, depth + 1))
  }
  if (typeof item !== 'object') return []

  const rawValue = firstDefined(item, VALUE_ALIASES)
  if (rawValue === undefined) {
    // No obvious value field: look one level down (e.g. `{ attribute: {...} }`).
    const childCandidates = Object.values(item).filter((value) => value && typeof value === 'object')
    if (childCandidates.length > 0 && depth < 2) {
      const nested = childCandidates.flatMap((value) => legacyHeuristic(value, options, typeHint, depth + 1))
      if (nested.length > 0) return nested
    }
    return []
  }

  const contextRaw = firstDefined(item, CONTEXT_ALIASES)
  const categoryRaw = firstDefined(item, CATEGORY_ALIASES)
  const familyRaw = firstDefined(item, FAMILY_ALIASES)
  const firstSeen = firstDefined(item, FIRST_SEEN_ALIASES)
  const lastSeen = firstDefined(item, LAST_SEEN_ALIASES)
  const confidence = firstDefined(item, CONFIDENCE_ALIASES)
  const tags = firstDefined(item, TAG_ALIASES)
  const resolvedType = typeHint ?? mapTypeHint(item.ioc_type) ?? mapTypeHint(item.type) ?? mapTypeHint(item.attribute_type)
  const categoryText = Array.isArray(categoryRaw) ? categoryRaw.join(' ') : String(categoryRaw ?? '')
  const context = Array.isArray(contextRaw) ? contextRaw.join(' ') : String(contextRaw ?? '')

  const records = []
  for (const value of toList(rawValue)) {
    const record = buildRecord({
      rawValue: value,
      typeHint: resolvedType,
      categoryText,
      context,
      family: typeof familyRaw === 'string' ? familyRaw : undefined,
      tags,
      firstSeen,
      lastSeen,
      confidence,
      feedUrl: options.feedUrl,
      sourceTags: options.sourceTags,
    })
    if (record) records.push(record)
  }
  return records
}

/** Extract records from a bare string value (possibly containing indicators). */
function recordsFromValue(value, fields, options) {
  const trimmed = value.trim()
  if (trimmed.length === 0) return []
  const single = buildRecord({
    rawValue: trimmed,
    typeHint: mapTypeHint(fields?.type),
    feedUrl: options.feedUrl,
    sourceTags: options.sourceTags,
  })
  if (single) return [single]
  // Multi-indicator strings are handled by the caller's extraction pass.
  return []
}
