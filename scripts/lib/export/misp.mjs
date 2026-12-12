/**
 * MISP 2.4 event export.
 *
 * The published indicator set becomes a single MISP event: one attribute per
 * indicator with a mapped MISP attribute type/category, first/last seen dates,
 * and tags for the Pig IOC type, threat categories, source ids, family and
 * TLP marking. The event is streamed as valid JSON.
 */
import { deterministicUuid, openGzipWriter } from './writer.mjs'

/** Map Pig IOC types to MISP attribute types. */
export const MISP_TYPE_MAP = {
  ipv4: 'ip-dst',
  ipv6: 'ip-dst',
  domain: 'domain',
  url: 'url',
  md5: 'md5',
  sha1: 'sha1',
  sha256: 'sha256',
  cve: 'vulnerability',
  cidr: 'text',
}

/**
 * Official MISP 2.4 category -> attribute-type matrix, restricted to the
 * attribute types this exporter emits (`ip-dst`, `domain`, `url`, `md5`,
 * `sha1`, `sha256`, `vulnerability`, `text`).
 *
 * Derived from MISP/MISP branch `2.4`,
 * `app/Model/Attribute.php::generateCategoryDefinitions()`:
 * https://github.com/MISP/MISP/blob/2.4/app/Model/Attribute.php
 * (the same matrix is published by the `/attributes/describeTypes` API as
 * `category_type_mappings`). Pairs outside this matrix are rejected/flagged by
 * MISP import validation, so the exporter must never emit one.
 *
 * @type {Record<string, Set<string>>}
 */
export const MISP_CATEGORY_TYPE_MATRIX = {
  'Internal reference': new Set(['text']),
  'Targeting data': new Set(),
  'Antivirus detection': new Set(['text']),
  'Payload delivery': new Set(['ip-dst', 'domain', 'url', 'md5', 'sha1', 'sha256', 'vulnerability', 'text']),
  'Artifacts dropped': new Set(['md5', 'sha1', 'sha256', 'text']),
  'Payload installation': new Set(['md5', 'sha1', 'sha256', 'vulnerability', 'text']),
  'Persistence mechanism': new Set(['text']),
  'Network activity': new Set(['ip-dst', 'domain', 'url', 'text']),
  'Payload type': new Set(['text']),
  Attribution: new Set(['text']),
  'External analysis': new Set(['ip-dst', 'domain', 'url', 'md5', 'sha1', 'sha256', 'vulnerability', 'text']),
  'Financial fraud': new Set(['text']),
  'Support Tool': new Set(['text']),
  'Social network': new Set(['text']),
  Person: new Set(['text']),
  Other: new Set(['text']),
}

/**
 * True when a (category, type) pair is accepted by MISP 2.4 import validation.
 * @param {string} category
 * @param {string} type
 */
export function isValidMispCategoryType(category, type) {
  return Boolean(MISP_CATEGORY_TYPE_MATRIX[category]?.has(type))
}

/**
 * Preferred MISP category for each Pig IOC threat category. Only used when the
 * pair is valid for the indicator's MISP attribute type; otherwise the per-type
 * default below wins. This keeps the semantic category where possible without
 * ever producing an invalid pair (e.g. `Attribution` + `domain`).
 */
const MISP_PREFERRED_CATEGORY = {
  c2: 'Network activity',
  botnet: 'Network activity',
  scanner: 'Network activity',
  bruteforce: 'Network activity',
  tor: 'Network activity',
  proxy: 'Network activity',
  'malware-distribution': 'Payload delivery',
  malware: 'Payload delivery',
  ransomware: 'Payload delivery',
  phishing: 'Payload delivery',
  exploit: 'External analysis',
  apt: 'External analysis',
  spam: 'Other',
  suspicious: 'Other',
  other: 'Other',
}

/** Safe per-type default category (always a valid MISP pair). */
const MISP_TYPE_DEFAULT_CATEGORY = {
  'ip-dst': 'Network activity',
  domain: 'Network activity',
  url: 'Network activity',
  md5: 'Payload delivery',
  sha1: 'Payload delivery',
  sha256: 'Payload delivery',
  vulnerability: 'External analysis',
  text: 'Other',
}

/**
 * Pick a MISP category that is valid for the indicator's MISP attribute type.
 * @param {{ type: string, categories?: string[] }} indicator
 * @returns {string}
 */
export function mispCategory(indicator) {
  const attributeType = MISP_TYPE_MAP[indicator.type] ?? 'text'
  // CVEs are vulnerability attributes; the canonical MISP category is
  // External analysis even when the derived threat categories (e.g. ransomware)
  // would otherwise suggest Payload delivery.
  if (attributeType === 'vulnerability') return 'External analysis'
  for (const threatCategory of indicator.categories ?? []) {
    const preferred = MISP_PREFERRED_CATEGORY[threatCategory]
    if (preferred && isValidMispCategoryType(preferred, attributeType)) return preferred
  }
  const fallback = MISP_TYPE_DEFAULT_CATEGORY[attributeType] ?? 'Other'
  return isValidMispCategoryType(fallback, attributeType) ? fallback : 'Other'
}

function mispDate(value) {
  if (!value) return undefined
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return undefined
  return date.toISOString().slice(0, 10)
}

/** Build the MISP attribute array (in memory; attribute objects are small). */
export function mispAttribute(indicator) {
  const uuid = deterministicUuid('misp-attribute', `${indicator.type}:${indicator.value}`)
  const tags = new Set(['tlp:clear', `pig-ioc:type:${indicator.type}`, `pig-ioc:status:${indicator.status}`])
  for (const category of indicator.categories ?? []) tags.add(`pig-ioc:category:${category}`)
  for (const source of indicator.sources ?? []) tags.add(`pig-ioc:source:${source.id}`)
  if (indicator.family) tags.add(`pig-ioc:family:${indicator.family}`)

  const attribute = {
    uuid,
    type: MISP_TYPE_MAP[indicator.type] ?? 'text',
    category: mispCategory(indicator),
    to_ids: true,
    distribution: '3',
    value: indicator.value,
    comment:
      `${indicator.type} indicator; confidence ${indicator.confidence}/100, quality ${indicator.quality}/100. ` +
      `Sources: ${(indicator.sources ?? []).map((source) => source.id).join(', ')}.`,
    first_seen: mispDate(indicator.firstSeen),
    last_seen: mispDate(indicator.lastSeen),
    Tag: [...tags].sort().map((name) => ({ name })),
  }
  if (indicator.type === 'cidr') attribute.comment = `CIDR network. ${attribute.comment}`
  if (indicator.geo?.countryCode) attribute.comment += ` Country: ${indicator.geo.countryCode}.`
  return attribute
}

/**
 * Write the MISP event to a gzip file.
 * @param {string} file
 * @param {object[]} indicators
 * @param {{generatedAt: string, buildId: string, attribution?: string}} options
 */
export async function writeMispEvent(file, indicators, options) {
  const writer = await openGzipWriter(file)
  const eventDate = options.generatedAt.slice(0, 10)
  const header = {
    Event: {
      uuid: deterministicUuid('misp-event', options.buildId),
      info: `Pig IOC threat intelligence export (${options.buildId})`,
      date: eventDate,
      timestamp: String(Math.floor(new Date(options.generatedAt).getTime() / 1000)),
      threat_level_id: '2',
      analysis: '2',
      distribution: '3',
      published: true,
      Orgc: { name: 'Pig IOC', uuid: deterministicUuid('misp-org', 'pig-ioc') },
      Tag: [
        { name: 'tlp:clear' },
        { name: 'pig-ioc:source:pigioc' },
      ],
      Attribute: [],
    },
  }
  const serialized = JSON.stringify(header)
  // Emit everything up to the attribute array, then stream attributes.
  const marker = '"Attribute":[]'
  const index = serialized.indexOf(marker)
  if (index === -1) throw new Error('internal: MISP header layout changed')
  await writer.write(serialized.slice(0, index) + '"Attribute":[')
  let first = true
  for (const indicator of indicators) {
    await writer.write(`${first ? '' : ','}${JSON.stringify(mispAttribute(indicator))}`)
    first = false
  }
  await writer.write(']}}')
  await writer.close()
  return { count: indicators.length }
}
