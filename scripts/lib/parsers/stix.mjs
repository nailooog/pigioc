/**
 * `stix` format parser — STIX 2.0/2.1 JSON bundles.
 *
 * Extracts indicators from:
 *  - `indicator` objects (`pattern` comparison expressions),
 *  - `observed-data` objects (embedded cyber-observable objects),
 *  - bare cyber-observable objects found in the bundle
 *    (`ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `file`, …).
 *
 * STIX patterns are parsed with a deliberately small comparison-expression
 * regular expression instead of a full pattern grammar: the crawler only needs
 * the concrete values, and the pipeline re-validates everything.
 */

import { extractCves, toIsoDate, truncateContext } from '../extract.mjs'
import { buildRecord, clampConfidence, mapCategoryText, mapTypeHint } from './fields.mjs'
import { ParseError } from './common.mjs'
import { parseJsonPayload } from './json.mjs'

export const meta = { needsPrimary: true, label: 'stix' }

/** STIX cyber-observable object types that carry an indicator value. */
const OBSERVABLE_TYPES = new Set(['ipv4-addr', 'ipv6-addr', 'domain-name', 'url', 'file', 'x509-certificate', 'network-traffic'])

/** STIX object type -> indicator type hint. */
const TYPE_HINTS = {
  'ipv4-addr': 'ipv4',
  'ipv6-addr': 'ipv6',
  'domain-name': 'domain',
  url: 'url',
  file: 'sha256',
  'x509-certificate': 'sha256',
}

/** Find the STIX object list in a bundle document. */
export function stixObjects(document) {
  if (Array.isArray(document)) return document
  if (!document || typeof document !== 'object') return []
  if (Array.isArray(document.objects)) return document.objects
  if (document.bundle && Array.isArray(document.bundle.objects)) return document.bundle.objects
  if (document.type === 'bundle' && Array.isArray(document.objects)) return document.objects
  return []
}

/**
 * Parse a STIX pattern into `{objectType, property, value}` comparisons.
 *
 * Examples:
 *  - `[ipv4-addr:value = '1.2.3.4']`
 *  - `[file:hashes.'SHA-256' = 'abc…']`
 *  - `[url:value = 'http://evil']`
 *
 * @param {string} pattern
 * @returns {Array<{objectType: string, property: string, value: string}>}
 */
export function parseStixPattern(pattern) {
  if (typeof pattern !== 'string') return []
  const results = []
  const comparison = /\[\s*([a-zA-Z0-9-]+)\s*:\s*([^\]=]+?)\s*=\s*'([^']+)'\s*\]/g
  for (const match of pattern.matchAll(comparison)) {
    const objectType = match[1].toLowerCase()
    const property = match[2].trim().toLowerCase().replace(/\s+/g, '')
    const value = match[3]
    results.push({ objectType, property, value })
  }
  // STIX allows multiple comparisons in one pattern: `[a:x='1' AND b:y='2']`.
  // The regex above requires `]` right after the comparison; handle the AND
  // form by re-scanning the interior of each pattern bracket group.
  if (results.length === 0) {
    const groups = pattern.match(/\[([^\]]+)\]/g) ?? []
    for (const group of groups) {
      for (const comparisonMatch of group.matchAll(/([a-zA-Z0-9-]+)\s*:\s*([^\s=]+)\s*=\s*'([^']+)'/g)) {
        results.push({
          objectType: comparisonMatch[1].toLowerCase(),
          property: comparisonMatch[2].trim().toLowerCase(),
          value: comparisonMatch[3],
        })
      }
    }
  }
  return results
}

/** Map a STIX property to an indicator type hint. */
function stixTypeHint(objectType, property) {
  const clean = String(property ?? '').toLowerCase().replace(/[^a-z0-9]/g, '')
  if (objectType === 'file') {
    if (clean.includes('sha256')) return 'sha256'
    if (clean.includes('sha1')) return 'sha1'
    if (clean.includes('md5')) return 'md5'
    return 'sha256'
  }
  if (objectType === 'x509-certificate') {
    if (clean.includes('sha1')) return 'sha1'
    return 'sha256'
  }
  if (objectType === 'network-traffic') return 'url'
  return TYPE_HINTS[objectType] ?? mapTypeHint(objectType)
}

/** Extract observable values from a bare STIX cyber-observable object. */
export function observableValues(object) {
  const values = []
  if (!object || typeof object !== 'object') return values
  const type = String(object.type ?? '').toLowerCase()
  if (type === 'file') {
    const hashes = object.hashes ?? {}
    for (const [key, value] of Object.entries(hashes)) {
      const typeHint = stixTypeHint('file', String(key).toLowerCase())
      if (typeof value === 'string') values.push({ value, typeHint })
    }
    if (typeof object.name === 'string' && /^[0-9a-f]{32,64}$/i.test(object.name)) {
      values.push({ value: object.name, typeHint: stixTypeHint('file', 'sha256') })
    }
    return values
  }
  if (typeof object.value === 'string') {
    values.push({ value: object.value, typeHint: TYPE_HINTS[type] ?? mapTypeHint(type) })
  }
  if (type === 'x509-certificate') {
    for (const key of ['hashes', 'serial_number']) {
      const field = object[key]
      if (field && typeof field === 'object') {
        for (const [hashName, hashValue] of Object.entries(field)) {
          if (typeof hashValue === 'string') values.push({ value: hashValue, typeHint: stixTypeHint('x509-certificate', hashName.toLowerCase()) })
        }
      }
    }
  }
  return values
}

/** Collect the observable objects keyed by id so observed-data/srcref can resolve. */
function observableIndex(objects) {
  const index = new Map()
  for (const object of objects) {
    if (object && typeof object === 'object' && typeof object.id === 'string' && ObservableTypeSet.has(String(object.type))) {
      index.set(object.id, object)
    }
  }
  return index
}

const ObservableTypeSet = OBSERVABLE_TYPES

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const text = ctx.primary?.text
  if (typeof text !== 'string' || text.trim().length === 0) throw new ParseError('empty STIX payload', { url: ctx.source?.url })
  const document = parseJsonPayload(text, ctx.primary?.finalUrl ?? ctx.source?.url)
  const objects = stixObjects(document)
  if (objects.length === 0) throw new ParseError('STIX bundle contained no objects', { url: ctx.primary?.finalUrl })
  const sourceTags = ctx.source?.tags ?? []
  const records = []
  const seen = new Set()
  const push = (record) => {
    if (!record) return
    const key = `${record.type}:${record.value}`
    if (seen.has(key)) return
    seen.add(key)
    records.push(record)
  }


  for (const object of objects) {
    if (!object || typeof object !== 'object') continue
    const type = String(object.type ?? '').toLowerCase()
    const labels = object.labels ?? object.indicator_types ?? []
    const categoryText = [
      ...(Array.isArray(labels) ? labels : [labels]),
      object.name,
      object.description,
    ]
      .filter((value) => typeof value === 'string')
      .join(' ')
    const context = truncateContext([object.name, object.description].filter((value) => typeof value === 'string').join(' — '), 300)
    const firstSeen = toIsoDate(object.created ?? object.first_observed)
    const lastSeen = toIsoDate(object.modified ?? object.last_observed)
    const confidence = clampConfidence(object.confidence)

    if (type === 'indicator') {
      for (const comparison of parseStixPattern(object.pattern)) {
        const typeHint = stixTypeHint(comparison.objectType, comparison.property)
        const record = buildRecord({
          rawValue: comparison.value,
          typeHint,
          categoryText,
          context,
          tags: Array.isArray(object.labels) ? object.labels : [],
          firstSeen,
          lastSeen,
          confidence,
          feedUrl: ctx.primary?.finalUrl,
          sourceTags,
        })
        push(record)
      }
      continue
    }

    if (type === 'observed-data') {
      const observedObjects = object.objects && typeof object.objects === 'object' ? Object.values(object.objects) : []
      const firstObserved = toIsoDate(object.first_observed) ?? firstSeen
      const lastObserved = toIsoDate(object.last_observed) ?? lastSeen
      for (const observable of observedObjects) {
        for (const { value, typeHint } of observableValues(observable)) {
          push(
            buildRecord({
              rawValue: value,
              typeHint,
              categoryText,
              context,
              tags: [],
              firstSeen: firstObserved,
              lastSeen: lastObserved,
              confidence,
              feedUrl: ctx.primary?.finalUrl,
              sourceTags,
            }),
          )
        }
      }
      continue
    }

    if (OBSERVABLE_TYPES.has(type)) {
      for (const { value, typeHint } of observableValues(object)) {
        push(
          buildRecord({
            rawValue: value,
            typeHint,
            categoryText,
            context,
            tags: [],
            firstSeen,
            lastSeen,
            confidence,
            feedUrl: ctx.primary?.finalUrl,
            sourceTags,
          }),
        )
      }
    }
  }

  if (records.length === 0) ctx.warn?.('stix.no_indicators', { objects: objects.length })
  ctx.logger?.debug?.('stix.parsed', { records: records.length, objects: objects.length })
  return records
}

/** Export for tests. */
export { extractCves, mapCategoryText }
