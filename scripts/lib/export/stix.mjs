/**
 * STIX 2.1 bundle export.
 *
 * Each Pig IOC indicator becomes a STIX `indicator` SDO with a valid STIX
 * patterning expression for its type. Pig IOC-specific fields (sources, geo,
 * ASN, confidence, quality, categories, status, related values) ride on custom
 * `x_pig_*` properties. For every indicator an observable SCO plus an
 * `observed-data` object are emitted so consumers can pivot on the raw
 * observable and its observation window.
 *
 * The bundle is streamed: `{"type":"bundle",...,"objects":[` then one JSON
 * object per write, then `]}`.
 */
import { deterministicUuid, openGzipWriter } from './writer.mjs'

/** STIX id prefix per observable type. */
const SCO_PREFIX = {
  ipv4: 'ipv4-addr',
  ipv6: 'ipv6-addr',
  domain: 'domain-name',
  url: 'url',
  md5: 'file',
  sha1: 'file',
  sha256: 'file',
  cve: 'x-pig-cve',
  cidr: 'x-pig-cidr',
}

/** STIX pattern for one indicator. */
export function stixPattern(indicator) {
  const { type, value } = indicator
  switch (type) {
    case 'ipv4':
      return `[ipv4-addr:value = '${value}']`
    case 'ipv6':
      return `[ipv6-addr:value = '${value}']`
    case 'domain':
      return `[domain-name:value = '${value}']`
    case 'url':
      return `[url:value = '${escapeStixString(value)}']`
    case 'md5':
      return `[file:hashes.'MD5' = '${value}']`
    case 'sha1':
      return `[file:hashes.'SHA-1' = '${value}']`
    case 'sha256':
      return `[file:hashes.'SHA-256' = '${value}']`
    case 'cve':
      return `[x-pig-cve:value = '${value}']`
    case 'cidr':
      return `[x-pig-cidr:value = '${value}']`
    default:
      throw new Error(`Unsupported STIX indicator type: ${type}`)
  }
}

function escapeStixString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")
}

/** Observable SCO for one indicator (deterministic id). */
export function stixObservable(indicator, generatedAt) {
  const prefix = SCO_PREFIX[indicator.type]
  const id = `${prefix}--${deterministicUuid('stix-sco', `${indicator.type}:${indicator.value}`)}`
  const base = { type: prefix, spec_version: '2.1', id }
  switch (indicator.type) {
    case 'ipv4':
      return { ...base, value: indicator.value }
    case 'ipv6':
      return { ...base, value: indicator.value }
    case 'domain':
      return { ...base, value: indicator.value }
    case 'url':
      return { ...base, value: indicator.value }
    case 'md5':
      return { ...base, hashes: { MD5: indicator.value } }
    case 'sha1':
      return { ...base, hashes: { 'SHA-1': indicator.value } }
    case 'sha256':
      return { ...base, hashes: { 'SHA-256': indicator.value } }
    default:
      return { ...base, value: indicator.value }
  }
}

/**
 * Clamp a data timestamp to the build instant so STIX `created` is never later
 * than `modified` (OASIS stix2-validator rejects that, and sources can supply a
 * firstSeen slightly ahead of the build due to feed clock skew/future fixtures).
 * @param {string|undefined} value
 * @param {string} generatedAt
 * @returns {string} RFC 3339 timestamp <= generatedAt
 */
export function clampToGeneratedAt(value, generatedAt) {
  const generated = new Date(generatedAt)
  if (!value) return Number.isFinite(generated.getTime()) ? generated.toISOString() : generatedAt
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return Number.isFinite(generated.getTime()) ? generated.toISOString() : generatedAt
  if (!Number.isFinite(generated.getTime())) return date.toISOString()
  return date.getTime() <= generated.getTime() ? date.toISOString() : generated.toISOString()
}

/** STIX indicator SDO for one Pig IOC record. */
export function stixIndicator(indicator, generatedAt, options = {}) {
  const id = `indicator--${deterministicUuid('stix-indicator', `${indicator.type}:${indicator.value}`)}`
  // `created` must be <= `modified`; clamp future sighting timestamps to the
  // build instant and preserve the original value in a custom property.
  const createdAt = clampToGeneratedAt(indicator.firstSeen, generatedAt)
  const modifiedAt = clampToGeneratedAt(generatedAt, generatedAt)
  const object = {
    type: 'indicator',
    spec_version: '2.1',
    id,
    created: createdAt,
    modified: modifiedAt,
    name: `${indicator.type}: ${indicator.value}`,
    description:
      `Pig IOC ${indicator.type} indicator (${indicator.status}, ` +
      `confidence ${indicator.confidence}, quality ${indicator.quality}).`,
    indicator_types: ['malicious-activity'],
    pattern: stixPattern(indicator),
    pattern_type: 'stix',
    pattern_version: '2.1',
    valid_from: createdAt,
    confidence: indicator.confidence,
    labels: indicator.categories,
    x_pig_ioc_type: indicator.type,
    x_pig_ioc_value: indicator.value,
    x_pig_defanged: indicator.defanged,
    x_pig_status: indicator.status,
    x_pig_quality: indicator.quality,
    x_pig_categories: indicator.categories,
    x_pig_tags: indicator.tags,
    x_pig_sources: indicator.sources,
  }
  if (indicator.firstSeen) object.x_pig_first_seen = indicator.firstSeen
  if (indicator.lastSeen) object.x_pig_last_seen = indicator.lastSeen
  if (indicator.family) object.x_pig_family = indicator.family
  if (indicator.cves?.length) object.x_pig_cves = indicator.cves
  if (indicator.geo) object.x_pig_geo = indicator.geo
  if (indicator.asn) object.x_pig_asn = indicator.asn
  if (indicator.related?.length) object.x_pig_related = indicator.related
  if (options.attribution) object.x_pig_attribution = options.attribution
  return object
}

/** observed-data SDO linking the indicator's observable. */
export function stixObservedData(indicator, generatedAt) {
  const sco = stixObservable(indicator, generatedAt)
  const id = `observed-data--${deterministicUuid('stix-observed-data', `${indicator.type}:${indicator.value}`)}`
  const created = clampToGeneratedAt(generatedAt, generatedAt)
  const firstObserved = clampToGeneratedAt(indicator.firstSeen, generatedAt)
  const lastObservedRaw = clampToGeneratedAt(indicator.lastSeen ?? indicator.firstSeen, generatedAt)
  const lastObserved = lastObservedRaw < firstObserved ? firstObserved : lastObservedRaw
  const object = {
    type: 'observed-data',
    spec_version: '2.1',
    id,
    created,
    modified: created,
    first_observed: firstObserved,
    last_observed: lastObserved,
    number_observed: Math.max(1, indicator.observations ?? 1),
    object_refs: [sco.id],
    x_pig_indicator_ref: `indicator--${deterministicUuid('stix-indicator', `${indicator.type}:${indicator.value}`)}`,
  }
  if (indicator.firstSeen && firstObserved !== indicator.firstSeen) object.x_pig_first_seen = indicator.firstSeen
  if (indicator.lastSeen && lastObserved !== indicator.lastSeen) object.x_pig_last_seen = indicator.lastSeen
  return object
}

/**
 * Write the STIX bundle to a gzip file.
 * @param {string} file
 * @param {object[]} indicators
 * @param {{generatedAt: string, buildId: string, attribution?: string}} options
 * @returns {Promise<{objects: number}>}
 */
export async function writeStixBundle(file, indicators, options) {
  const writer = await openGzipWriter(file)
  const bundleId = `bundle--${deterministicUuid('stix-bundle', options.buildId)}`
  const header = JSON.stringify({
    type: 'bundle',
    spec_version: '2.1',
    id: bundleId,
    objects: [],
  })
  // Strip the closing brace so the object list can be streamed.
  await writer.write(header.slice(0, -1).replace('"objects":[]', '"objects":['))
  let objects = 0
  let first = true
  const emit = async (object) => {
    await writer.write(`${first ? '' : ','}${JSON.stringify(object)}`)
    first = false
    objects += 1
  }
  await emit({
    type: 'identity',
    spec_version: '2.1',
    id: `identity--${deterministicUuid('stix-identity', 'pig-ioc')}`,
    created: options.generatedAt,
    modified: options.generatedAt,
    name: 'Pig IOC',
    description: 'Pig IOC — free IP and domain threat-intelligence service.',
    identity_class: 'system',
    x_pig_attribution: options.attribution,
  })
  for (const indicator of indicators) {
    await emit(stixIndicator(indicator, options.generatedAt, { attribution: options.attribution }))
    await emit(stixObservedData(indicator, options.generatedAt))
    await emit(stixObservable(indicator, options.generatedAt))
  }
  await writer.write(']}')
  await writer.close()
  return { objects }
}
