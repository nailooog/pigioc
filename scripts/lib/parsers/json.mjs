/**
 * `json` format parser.
 *
 * Resolves a configurable `itemsPath` (dot/bracket path with `[*]` wildcards),
 * maps fields with `options.fields`, and falls back to recursive heuristics for
 * plain arrays of strings/objects. Malformed JSON fails the source with a clear
 * `ParseError`; malformed individual items are skipped.
 */

import { extractIndicators, defangValue, truncateContext } from '../extract.mjs'
import { legacyHeuristic, recordsFromObject } from './fields.mjs'
import { ParseError, getPrimaryText, errorMessage } from './common.mjs'

export const meta = { needsPrimary: true, label: 'json' }

/**
 * Split an items path into segments. Supports `data.items[*].value`,
 * `results[0]`, `$` and bare `[*]`.
 *
 * @param {string} itemsPath
 * @returns {string[]}
 */
export function tokenizeItemsPath(itemsPath) {
  if (typeof itemsPath !== 'string' || itemsPath.length === 0) return []
  let path = itemsPath.trim()
  if (path === '$' || path === '.') return []
  path = path.replace(/^\$\.?/, '')
  path = path.replace(/\[(\*|\d+)\]/g, '.$1')
  return path
    .split('.')
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0)
}

/**
 * Walk a parsed JSON document following `segments`, flattening arrays as it
 * goes so that `[*]` and implicit array traversal behave the same way.
 *
 * @param {unknown} value
 * @param {string[]} segments
 * @param {number} [depth]
 * @returns {unknown[]}
 */
function walkPath(value, segments, depth = 0) {
  if (depth > 50 || value === null || value === undefined) return []
  if (segments.length === 0) {
    if (Array.isArray(value)) return value.flat(3)
    return [value]
  }
  const [segment, ...rest] = segments
  if (segment === '*') {
    if (Array.isArray(value)) return value.flatMap((entry) => walkPath(entry, rest, depth + 1))
    if (value && typeof value === 'object') return Object.values(value).flatMap((entry) => walkPath(entry, rest, depth + 1))
    return []
  }
  if (Array.isArray(value)) {
    // Implicit array traversal before the requested key.
    return value.flatMap((entry) => walkPath(entry, segments, depth + 1))
  }
  if (typeof value !== 'object') return []
  const next = value[segment]
  if (next === undefined) return []
  return walkPath(next, rest, depth + 1)
}

/**
 * Resolve the item list from a parsed document.
 *
 * @param {unknown} document
 * @param {string} [itemsPath]
 * @returns {{items: unknown[], autoDetected: boolean}}
 */
export function resolveItems(document, itemsPath) {
  const segments = tokenizeItemsPath(itemsPath)
  if (segments.length > 0) {
    const items = walkPath(document, segments)
    return { items: items.filter((item) => item !== undefined), autoDetected: false }
  }
  if (Array.isArray(document)) return { items: document, autoDetected: false }
  if (document && typeof document === 'object') {
    // Prefer well-known container keys, then fall back to the first array value.
    const preferredKeys = ['data', 'items', 'indicators', 'results', 'objects', 'entries', 'iocs', 'urls', 'domains', 'vulnerabilities', 'attributes', 'response']
    for (const key of preferredKeys) {
      const value = document[key]
      if (Array.isArray(value) && value.length > 0) return { items: value, autoDetected: true }
    }
    for (const value of Object.values(document)) {
      if (Array.isArray(value) && value.length > 0 && typeof value[0] === 'object') {
        return { items: value, autoDetected: true }
      }
    }
    return { items: [document], autoDetected: true }
  }
  return { items: [], autoDetected: false }
}

/**
 * Convert one item (string, object, nested array) into intermediate records.
 *
 * @param {unknown} item
 * @param {object} [fields]
 * @param {object} [options]
 * @returns {object[]}
 */
export function itemToRecords(item, fields = {}, options = {}) {
  if (item === null || item === undefined) return []
  if (typeof item === 'string' || typeof item === 'number') {
    const value = String(item).trim()
    if (value.length === 0) return []
    // A JSON array element is normally exactly one indicator; if it contains a
    // longer snippet fall back to bulk extraction.
    const single = recordsFromObject(value, fields, options)
    if (single.length > 0) return single
    return extractIndicators(value, { max: 50 }).map((indicator) => ({
      value: indicator.raw ?? indicator.value,
      type: indicator.type,
      categories: [],
      tags: [...(options.sourceTags ?? [])],
      context: truncateContext(value, 300),
      feedUrl: options.feedUrl,
    }))
  }
  if (Array.isArray(item)) {
    return item.flatMap((entry) => itemToRecords(entry, fields, options))
  }
  if (typeof item !== 'object') return []
  const mapped = recordsFromObject(item, fields, options)
  if (mapped.length > 0) return mapped
  const heuristic = legacyHeuristic(item, options)
  if (heuristic.length > 0) return heuristic
  // Last resort: collect indicator-like leaf strings with their field context.
  const leafRecords = []
  for (const [key, value] of Object.entries(item)) {
    if (typeof value !== 'string' || value.length > 2000) continue
    const indicators = extractIndicators(value, { max: 20 })
    for (const indicator of indicators) {
      leafRecords.push({
        value: indicator.raw ?? indicator.value,
        type: indicator.type,
        categories: [],
        tags: [...(options.sourceTags ?? []), key.toLowerCase()],
        context: truncateContext(`${key}: ${value}`, 300),
        feedUrl: options.feedUrl,
      })
    }
  }
  return leafRecords
}

/**
 * Parse a JSON string, with optional tolerance for UTF-8 BOMs.
 * @param {string} text
 * @param {string} [url]
 * @returns {unknown}
 */
export function parseJsonPayload(text, url) {
  let cleaned = text.replace(/^\ufeff/, '').trim()
  // Some endpoints prefix JSON with an anti-XSSI line: `)]}'\n`.
  if (cleaned.startsWith(")]}'")) cleaned = cleaned.slice(4).trim()
  if (cleaned.length === 0) throw new ParseError('empty JSON payload', { url })
  try {
    return JSON.parse(cleaned)
  } catch (error) {
    throw new ParseError(`invalid JSON: ${errorMessage(error).slice(0, 200)}`, { url })
  }
}

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const text = getPrimaryText(ctx)
  const options = ctx.options ?? {}
  const feedUrl = ctx.primary?.finalUrl ?? ctx.source?.url
  const document = parseJsonPayload(text, feedUrl)
  const { items, autoDetected } = resolveItems(document, options.itemsPath)
  if (autoDetected) ctx.logger?.debug?.('json.auto_items_path', { items: items.length })
  const records = []
  const seen = new Set()
  let malformed = 0
  for (const item of items) {
    let itemRecords
    try {
      itemRecords = itemToRecords(item, options.fields ?? {}, {
        sourceTags: ctx.source?.tags ?? [],
        feedUrl,
      })
    } catch (error) {
      malformed += 1
      ctx.warn?.('json.item_failed', { error: errorMessage(error) })
      continue
    }
    for (const record of itemRecords) {
      const key = `${record.type}:${record.value}`
      if (seen.has(key)) continue
      seen.add(key)
      records.push(record)
    }
  }
  if (records.length === 0 && items.length > 0) {
    ctx.warn?.('json.no_indicators', { items: items.length })
  }
  if (malformed > 0) ctx.warn?.('json.malformed_items', { malformed, parsed: records.length })
  ctx.logger?.debug?.('json.parsed', { records: records.length, items: items.length })
  return records
}

/** Re-exported for format-specific parsers (STIX/MISP/API). */
export { defangValue }
