/**
 * `misp` format parser — MISP JSON events / attribute dumps / feed manifests.
 *
 * Supported payload shapes:
 *  - `{"Event": {"Attribute": [...]}}` (MISP event export)
 *  - `{"response": [{"Event": {...}}, ...]}` (MISP API response)
 *  - `[{...events}]`, `[{"Attribute": [...]}]`, `{"Attribute": [...]}` and
 *    `{"attributes": [...]}` (attribute dumps),
 *  - a MISP feed `manifest.json` (auto-detected, or `options.feedManifest`):
 *    the most recent events are fetched from `<feed>/<uuid>.json`.
 *
 * Only attribute values and short context are kept; event bodies are not
 * stored. The parser maps MISP attribute types to the platform's IOC types and
 * tolerates the usual MISP quirks (epoch timestamps, `|` composite types,
 * attributes behind `Attribute`/`attribute` keys).
 */

import { truncateContext, toIsoDate } from '../extract.mjs'
import { buildRecord, clampConfidence } from './fields.mjs'
import { ParseError, errorMessage } from './common.mjs'
import { parseJsonPayload } from './json.mjs'

export const meta = { needsPrimary: true, label: 'misp' }

/** MISP attribute types mapped to crawler indicator type hints. */
const ATTRIBUTE_TYPE_MAP = {
  'ip-src': 'ipv4',
  'ip-dst': 'ipv4',
  'ip-src|port': 'ipv4',
  'ip-dst|port': 'ipv4',
  'ip-src|dst': null,
  'domain': 'domain',
  'hostname': 'domain',
  'domain|ip': null,
  'url': 'url',
  'uri': 'url',
  'link': 'url',
  'md5': 'md5',
  'sha1': 'sha1',
  'sha256': 'sha256',
  'filename|md5': 'md5',
  'filename|sha1': 'sha1',
  'filename|sha256': 'sha256',
  'x509-fingerprint-sha1': 'sha1',
  'x509-fingerprint-sha256': 'sha256',
  'vulnerability': 'cve',
}

const DEFAULT_MAX_MANIFEST_EVENTS = 3
const MAX_MANIFEST_EVENTS = 200

/** True when the JSON document looks like an event rather than a feed manifest. */
function looksLikeEvent(value) {
  return Boolean(value && typeof value === 'object' && (value.Event || value.Attribute || value.attributes || value.info || value.Attributes))
}

/**
 * Detect a MISP feed manifest and return its entries.
 *
 * @param {unknown} document
 * @returns {Array<object>|null}
 */
export function detectManifest(document) {
  let candidates = null
  if (Array.isArray(document)) candidates = document
  else if (document && typeof document === 'object' && Array.isArray(document.manifest)) candidates = document.manifest
  else if (document && typeof document === 'object' && Array.isArray(document.events) && !looksLikeEvent(document.events[0])) candidates = document.events
  if (candidates && candidates.length > 0) {
    const manifestEntries = candidates.filter(
      (entry) =>
        entry &&
        typeof entry === 'object' &&
        typeof entry.uuid === 'string' &&
        (entry.event_id !== undefined || entry.timestamp !== undefined) &&
        !entry.Event &&
        !entry.Attribute,
    )
    if (manifestEntries.length === candidates.length) return manifestEntries
  }
  // MISP feed manifests are also published as an object map keyed by event
  // UUID (`{"<uuid>": {"Orgc": …, "Tag": […], "info": …, "timestamp": …}}`),
  // which is the form served by the CIRCL OSINT feed.
  if (document && typeof document === 'object' && !Array.isArray(document)) {
    const keys = Object.keys(document)
    if (keys.length === 0 || keys.includes('Event') || keys.includes('Attribute')) return null
    const entries = []
    for (const key of keys) {
      const entry = document[key]
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null
      if (entry.Event || entry.Attribute || entry.attributes) return null
      if (typeof entry.timestamp === 'undefined' && typeof entry.event_id === 'undefined') return null
      if (typeof entry.info !== 'string' && !entry.Orgc) return null
      entries.push({ uuid: key, ...entry })
    }
    return entries.length > 0 ? entries : null
  }
  return null
}

/**
 * Collect attribute/event pairs from any supported MISP payload shape.
 *
 * @param {unknown} document
 * @returns {Array<{attribute: object, event: object|null}>}
 */
export function collectAttributes(document) {
  const pairs = []
  const seen = new Set()
  const addEvent = (event) => {
    if (!event || typeof event !== 'object') return
    if (seen.has(event)) return
    seen.add(event)
    const attributes = event.Attribute ?? event.attributes ?? event.Attributes
    if (Array.isArray(attributes)) {
      for (const attribute of attributes) pairs.push({ attribute, event })
    } else if (attributes && typeof attributes === 'object') {
      for (const attribute of Object.values(attributes)) pairs.push({ attribute, event })
    }
    // MISP objects (Attack Pattern, File, …) nest attributes below Object.
    const objects = event.Object ?? event.objects
    if (Array.isArray(objects)) {
      for (const object of objects) {
        const objectAttributes = object?.Attribute ?? object?.attributes
        if (Array.isArray(objectAttributes)) {
          for (const attribute of objectAttributes) pairs.push({ attribute, event })
        }
      }
    }
  }

  const walk = (value, depth = 0) => {
    if (depth > 6 || value === null || value === undefined) return
    if (Array.isArray(value)) {
      for (const entry of value) walk(entry, depth + 1)
      return
    }
    if (typeof value !== 'object') return
    if (value.Event) {
      addEvent(value.Event)
      if (value.Attribute) addEvent(value)
      return
    }
    if (value.response) {
      walk(value.response, depth + 1)
      return
    }
    if (value.Attribute || value.attributes) {
      addEvent(value)
      return
    }
    if (value.events) {
      walk(value.events, depth + 1)
      return
    }
    if (value.manifest) return
    // Fallback: look for nested event-like objects.
    for (const entry of Object.values(value)) {
      if (entry && typeof entry === 'object') walk(entry, depth + 1)
    }
  }
  walk(document)
  return pairs
}

/** Map a MISP attribute to `{values, typeHint}` (composite types can expand). */
export function attributeValues(attribute) {
  if (!attribute || typeof attribute !== 'object') return []
  const type = String(attribute.type ?? '').toLowerCase()
  let value = typeof attribute.value === 'string' ? attribute.value.trim() : ''
  if (value.length === 0) return []
  if (type === 'domain|ip') {
    const parts = value.split('|')
    return [
      ...(parts[0] ? [{ value: parts[0], typeHint: 'domain' }] : []),
      ...(parts[1] ? [{ value: parts[1], typeHint: 'ipv4' }] : []),
    ]
  }
  if (type.includes('|')) {
    // `filename|sha256` and `ip-src|port`: the hash/address is the last part.
    const typeHint = ATTRIBUTE_TYPE_MAP[type]
    if (typeHint) {
      const parts = value.split('|')
      return [{ value: parts[parts.length - 1], typeHint }]
    }
    return []
  }
  const typeHint = ATTRIBUTE_TYPE_MAP[type] ?? (type === 'vulnerability' ? 'cve' : undefined)
  if (!typeHint) return []
  return [{ value, typeHint }]
}

/** Normalize a MISP tag list into plain tag names. */
function tagNames(event, attribute) {
  const tags = []
  for (const source of [attribute?.Tag, attribute?.tags, event?.Tag, event?.tags]) {
    if (!Array.isArray(source)) continue
    for (const tag of source) {
      if (typeof tag === 'string') tags.push(tag)
      else if (tag && typeof tag === 'object' && typeof tag.name === 'string') tags.push(tag.name)
    }
  }
  return tags
}

/** Extract event-level context fields. */
function eventContext(event) {
  if (!event || typeof event !== 'object') return {}
  const info = typeof event.info === 'string' ? event.info : ''
  const published = toIsoDate(event.date ?? event.timestamp ?? event.publish_timestamp)
  const threatLevel = event.threat_level_id ?? event.threat_level
  return { info, published, threatLevel }
}

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const text = ctx.primary?.text
  if (typeof text !== 'string' || text.trim().length === 0) throw new ParseError('empty MISP payload', { url: ctx.source?.url })
  const primaryUrl = ctx.primary?.finalUrl ?? ctx.source?.url
  const document = parseJsonPayload(text, primaryUrl)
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

  const manifest = detectManifest(document)
  let documents = [{ document, pageUrl: primaryUrl }]
  if (manifest) {
    if (ctx.source?.options?.feedManifest === false) {
      throw new ParseError('payload is a MISP feed manifest but options.feedManifest is disabled', { url: primaryUrl })
    }
    const sorted = [...manifest].sort((a, b) => Number(b.timestamp ?? 0) - Number(a.timestamp ?? 0))
    const configured = Number(ctx.source?.options?.maxManifestEvents)
    const eventLimit = Number.isFinite(configured) && configured > 0 ? Math.min(configured, MAX_MANIFEST_EVENTS) : DEFAULT_MAX_MANIFEST_EVENTS
    const selected = sorted.slice(0, Math.min(eventLimit, Math.max(1, Math.floor((ctx.maxRecords ?? 2000) / 50))))
    documents = []
    let failures = 0
    for (const entry of selected) {
      const eventUrl = new URL(`${entry.uuid}.json`, primaryUrl).toString()
      try {
        const response = await ctx.fetch(eventUrl)
        documents.push({ document: parseJsonPayload(response.text, eventUrl), pageUrl: eventUrl })
      } catch (error) {
        failures += 1
        ctx.warn?.('misp.event_fetch_failed', { url: eventUrl, error: errorMessage(error) })
      }
    }
    if (documents.length === 0) {
      throw new ParseError(`MISP feed manifest: all ${selected.length} event fetches failed`, { url: primaryUrl })
    }
    if (failures > 0) ctx.warn?.('misp.event_fetch_partial', { failures, fetched: documents.length })
  }

  for (const { document: doc, pageUrl } of documents) {
    const pairs = collectAttributes(doc)
    for (const { attribute, event } of pairs) {
      const { info, published } = eventContext(event)
      const tags = tagNames(event, attribute)
      const comment = typeof attribute.comment === 'string' ? attribute.comment : ''
      const context = truncateContext([comment, info].filter(Boolean).join(' — '), 300)
      const categoryText = [attribute.category, info, tags.join(' ')].filter((value) => typeof value === 'string').join(' ')
      const firstSeen = toIsoDate(attribute.first_seen ?? attribute.timestamp) ?? published
      const lastSeen = toIsoDate(attribute.last_seen) ?? published
      const confidence = clampConfidence(attribute.confidence) ?? (attribute.to_ids ? 70 : undefined)
      for (const { value, typeHint } of attributeValues(attribute)) {
        push(
          buildRecord({
            rawValue: value,
            typeHint,
            categoryText,
            context,
            tags,
            firstSeen,
            lastSeen,
            confidence,
            feedUrl: pageUrl,
            sourceTags,
          }),
        )
      }
    }
  }

  if (records.length === 0) ctx.warn?.('misp.no_indicators', { events: documents.length })
  ctx.logger?.debug?.('misp.parsed', { records: records.length, events: documents.length })
  return records
}
