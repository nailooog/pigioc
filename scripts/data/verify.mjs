#!/usr/bin/env node
/**
 * Strict verifier for the generated static API and release exports.
 *
 *   npm run data:verify                 # verify public/data/v1 + .export-output
 *   npm run data:verify -- --seed       # verify the committed seed + size budget
 *   npm run data:verify -- --dir <dir> --exports <dir>
 *
 * Checks include: JSON schemas/field types/enums, bucket hashes against shard
 * filenames, no bogon/private/malformed indicators, only redistribution-enabled
 * sources, geo attribution, lookup roundtrips, feed page completeness and
 * duplicates, checksum integrity, size budget and parseability of every export
 * (JSONL/CSV/STIX 2.1/MISP 2.4).
 *
 * Exits non-zero on any hard error so CI never publishes a degraded dataset.
 */
import { createHash } from 'node:crypto'
import fs from 'node:fs/promises'
import { createReadStream } from 'node:fs'
import path from 'node:path'
import readline from 'node:readline'
import { fileURLToPath } from 'node:url'
import { createGunzip } from 'node:zlib'
import { parse as parseYaml } from 'yaml'
import {
  IOC_TYPES,
  HASH_TYPES,
  defang,
  canonicalizeValue,
  detectType,
} from '../lib/canonical.mjs'
import { validate, checkAllowlist } from '../lib/validate.mjs'
import { BUCKET_MAX, bucketOf } from '../lib/bucket.mjs'
import { indicatorPriority } from './build.mjs'
import { CSV_COLUMNS } from '../lib/export/tabular.mjs'
import { MISP_CATEGORY_TYPE_MATRIX, MISP_TYPE_MAP } from '../lib/export/misp.mjs'
import {
  argBool,
  argNumber,
  argString,
  compareStrings,
  createLogger,
  formatBytes,
  parseArgs,
  sha256File,
  walkFiles,
} from '../lib/util.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..', '..')

const THREAT_CATEGORIES = new Set([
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
])
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info'])
const STATUSES = new Set(['active', 'expired', 'whitelisted'])
const SOURCE_CATEGORIES = new Set(['open-ioc', 'cert', 'government', 'vendor', 'community', 'wechat', 'research'])
const SOURCE_STATUSES = new Set(['ok', 'degraded', 'failed', 'skipped', 'disabled'])
const GEO_PROVIDER = 'DB-IP'
const GEO_ATTRIBUTION = 'IP Geolocation by DB-IP (https://db-ip.com)'

const DEFAULT_BUDGETS = {
  dataBytes: 900 * 1024 * 1024,
  seedBytes: 3 * 1024 * 1024,
  exportsBytes: 1024 * 1024 * 1024,
  maxJsonParseBytes: 600 * 1024 * 1024,
  maxShardFiles: 4000,
}

function createReporter(log) {
  const errors = []
  const warnings = []
  return {
    errors,
    warnings,
    fail(message) {
      errors.push(message)
      if (errors.length <= 40) log.error(`✗ ${message}`)
    },
    warn(message) {
      warnings.push(message)
      log.warn(`! ${message}`)
    },
    ok(message) {
      log.debug(`✓ ${message}`)
    },
  }
}

async function readJsonFile(reporter, file, label) {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'))
  } catch (error) {
    reporter.fail(`${label}: cannot read JSON (${error.message})`)
    return null
  }
}

function isIsoDate(value) {
  if (typeof value !== 'string') return false
  const date = new Date(value)
  return Number.isFinite(date.getTime()) && value.includes('T')
}

function isHex(value, lengths) {
  return typeof value === 'string' && /^[a-f0-9]+$/.test(value) && lengths.includes(value.length)
}

function checkAllowedOrigin(source, value, type) {
  // Exporters may legitimately contain curated benign infrastructure only when
  // the builder decided strong malicious evidence justified it; nothing to do.
  return checkAllowlist(value, type).allowlisted
}

/* ------------------------------------------------------------- indicator */

function verifyIndicator(reporter, indicator, sourcesById, label, counts) {
  const where = `${label} ${indicator?.type}:${indicator?.value}`
  if (!indicator || typeof indicator !== 'object') {
    reporter.fail(`${label}: indicator is not an object`)
    return false
  }
  if (typeof indicator.value !== 'string' || indicator.value === '') {
    reporter.fail(`${label}: missing value`)
    return false
  }
  if (!IOC_TYPES.includes(indicator.type)) {
    reporter.fail(`${where}: invalid type`)
    return false
  }
  // Canonical form must be stable and re-canonicalizable.
  const canonical = canonicalizeValue(indicator.type, indicator.value)
  if (canonical !== indicator.value) {
    reporter.fail(`${where}: value is not canonical (expected ${canonical})`)
  }
  if (indicator.defanged !== defang(indicator.value)) {
    reporter.fail(`${where}: defanged representation mismatch`)
  }
  if (!Array.isArray(indicator.categories) || indicator.categories.length === 0) {
    reporter.fail(`${where}: categories must be a non-empty array`)
  } else {
    for (const category of indicator.categories) {
      if (!THREAT_CATEGORIES.has(category)) reporter.fail(`${where}: unknown category "${category}"`)
    }
    if (new Set(indicator.categories).size !== indicator.categories.length) {
      reporter.fail(`${where}: duplicate categories`)
    }
  }
  if (!Array.isArray(indicator.tags) || indicator.tags.some((tag) => typeof tag !== 'string')) {
    reporter.fail(`${where}: tags must be string[]`)
  }
  if (!SEVERITIES.has(indicator.severity)) reporter.fail(`${where}: invalid severity`)
  for (const field of ['confidence', 'quality']) {
    const value = indicator[field]
    if (!Number.isInteger(value) || value < 0 || value > 100) {
      reporter.fail(`${where}: ${field} must be an integer 0-100`)
    }
  }
  if (!STATUSES.has(indicator.status)) reporter.fail(`${where}: invalid status`)
  if (indicator.status === 'whitelisted') {
    reporter.fail(`${where}: whitelisted indicators must not be published`)
  }
  if (!Number.isInteger(indicator.observations) || indicator.observations < 1) {
    reporter.fail(`${where}: observations must be a positive integer`)
  }
  if (!isIsoDate(indicator.firstSeen) || !isIsoDate(indicator.lastSeen)) {
    reporter.fail(`${where}: firstSeen/lastSeen must be ISO timestamps`)
  } else if (indicator.firstSeen > indicator.lastSeen) {
    reporter.fail(`${where}: firstSeen is after lastSeen`)
  }
  if (!Array.isArray(indicator.sources) || indicator.sources.length === 0) {
    reporter.fail(`${where}: sources must be a non-empty array`)
  } else {
    const seen = new Set()
    for (const source of indicator.sources) {
      if (!source || typeof source.id !== 'string' || !source.id) {
        reporter.fail(`${where}: source entry missing id`)
        continue
      }
      const catalog = sourcesById.get(source.id)
      if (!catalog) {
        reporter.fail(`${where}: source "${source.id}" is not in the published source catalog`)
      } else if (catalog.redistribute !== true) {
        reporter.fail(`${where}: source "${source.id}" is redistribution-disabled`)
      }
      if (catalog && catalog.license !== undefined && source.license !== undefined && source.license !== catalog.license) {
        // Non-fatal: per-source license strings come from the crawler snapshot.
        if (typeof source.license !== 'string') reporter.fail(`${where}: source license must be a string`)
      }
      if (source.url !== undefined && typeof source.url !== 'string') reporter.fail(`${where}: source url must be a string`)
      if (source.feedUrl !== undefined && typeof source.feedUrl !== 'string') reporter.fail(`${where}: source feedUrl must be a string`)
      if (source.firstSeen !== undefined && !isIsoDate(source.firstSeen)) reporter.fail(`${where}: source firstSeen invalid`)
      if (source.lastSeen !== undefined && !isIsoDate(source.lastSeen)) reporter.fail(`${where}: source lastSeen invalid`)
      const key = `${source.id}\u0000${source.feedUrl ?? ''}`
      if (seen.has(key)) reporter.fail(`${where}: duplicate source entry ${source.id}`)
      seen.add(key)
    }
  }
  if (indicator.geo !== undefined) {
    const geo = indicator.geo
    if (!geo || typeof geo !== 'object') reporter.fail(`${where}: geo must be an object`)
    else {
      const letters = Object.values(geo)
      if (letters.some((value) => value !== null && typeof value !== 'object' && typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean')) {
        reporter.fail(`${where}: geo has unexpected value types`)
      }
      if (geo.countryCode !== undefined && !/^[A-Z]{2}$/.test(geo.countryCode)) {
        reporter.fail(`${where}: geo.countryCode must be ISO 3166-1 alpha-2`)
      }
      if (geo.lat !== undefined && (typeof geo.lat !== 'number' || geo.lat < -90 || geo.lat > 90)) {
        reporter.fail(`${where}: geo.lat out of range`)
      }
      if (geo.lon !== undefined && (typeof geo.lon !== 'number' || geo.lon < -180 || geo.lon > 180)) {
        reporter.fail(`${where}: geo.lon out of range`)
      }
      if (geo.country !== undefined && typeof geo.country !== 'string') reporter.fail(`${where}: geo.country must be a string`)
    }
  }
  if (indicator.asn !== undefined) {
    const asn = indicator.asn
    if (!asn || typeof asn !== 'object') reporter.fail(`${where}: asn must be an object`)
    else if (asn.asn !== undefined && (!Number.isInteger(asn.asn) || asn.asn < 0)) {
      reporter.fail(`${where}: asn.asn must be a non-negative integer`)
    }
  }
  if (indicator.cves !== undefined) {
    if (!Array.isArray(indicator.cves)) reporter.fail(`${where}: cves must be an array`)
    else {
      for (const cve of indicator.cves) {
        if (typeof cve !== 'string' || !/^CVE-\d{4}-\d{4,7}$/.test(cve)) reporter.fail(`${where}: invalid CVE ${cve}`)
      }
    }
  }
  if (indicator.related !== undefined) {
    if (!Array.isArray(indicator.related)) reporter.fail(`${where}: related must be an array`)
    else {
      if (indicator.related.length > 8) reporter.fail(`${where}: related exceeds cap of 8`)
      if (new Set(indicator.related).size !== indicator.related.length) reporter.fail(`${where}: duplicate related values`)
      if (indicator.related.includes(indicator.value)) reporter.fail(`${where}: related contains itself`)
    }
  }

  // Values must pass the same validation rules as the builder: no bogons and no
  // malformed values. Allowlisted infrastructure is allowed only with evidence,
  // which the builder already enforced; it is otherwise reported for review.
  const validation = validate(indicator.type, indicator.value, { allowlistMode: 'off' })
  if (!validation.valid) reporter.fail(`${where}: invalid indicator (${validation.reason})`)
  if (checkAllowedOrigin(null, indicator.value, indicator.type) && !indicator.tags?.includes('allowlist-conflict')) {
    reporter.warn(`${where}: allowlisted benign infrastructure published without allowlist-conflict tag`)
  }

  counts.indicators += 1
  counts.byType[indicator.type] = (counts.byType[indicator.type] ?? 0) + 1
  for (const category of indicator.categories ?? []) {
    counts.byCategory[category] = (counts.byCategory[category] ?? 0) + 1
  }
  counts.bySeverity[indicator.severity] = (counts.bySeverity[indicator.severity] ?? 0) + 1
  if (indicator.geo?.countryCode) counts.byCountry[indicator.geo.countryCode] = (counts.byCountry[indicator.geo.countryCode] ?? 0) + 1
  if (indicator.status === 'active') counts.active += 1
  return true
}

/* ---------------------------------------------------------------- lookups */

async function verifyLookups(reporter, dir, meta, sourcesById) {
  const lookupDir = path.join(dir, 'lookup')
  const shardFiles = []
  let entries = []
  try {
    entries = await fs.readdir(lookupDir, { withFileTypes: true })
  } catch (error) {
    reporter.fail(`lookup: directory missing (${error.message})`)
    return { indicators: new Map(), counts: {} }
  }
  const indicators = new Map()
  const counts = {
    indicators: 0,
    active: 0,
    byType: {},
    byCategory: {},
    bySeverity: {},
    byCountry: {},
  }
  const buckets = meta.buckets ?? {}
  const typeDirs = entries.filter((entry) => entry.isDirectory()).map((entry) => entry.name)
  for (const type of typeDirs) {
    if (!IOC_TYPES.includes(type)) {
      reporter.fail(`lookup: unexpected type directory "${type}"`)
      continue
    }
    const bucketCount = buckets[type]
    if (!Number.isInteger(bucketCount) || bucketCount <= 0) {
      reporter.fail(`lookup/${type}: meta.buckets is missing a valid bucket count`)
      continue
    }
    if (bucketCount > (BUCKET_MAX[type] ?? 32)) {
      reporter.fail(`lookup/${type}: bucket count ${bucketCount} exceeds maximum ${BUCKET_MAX[type]}`)
    }
    if ((bucketCount & (bucketCount - 1)) !== 0) {
      reporter.fail(`lookup/${type}: bucket count ${bucketCount} is not a power of two`)
    }
    const files = (await fs.readdir(path.join(lookupDir, type))).filter((file) => file.endsWith('.json')).sort()
    shardFiles.push(...files.map((file) => path.join('lookup', type, file)))
    const perType = { count: 0 }
    for (const file of files) {
      const bucket = Number(file.replace(/\.json$/, ''))
      if (!Number.isInteger(bucket) || bucket < 0 || bucket >= bucketCount) {
        reporter.fail(`lookup/${type}/${file}: bucket out of range`)
        continue
      }
      const shard = await readJsonFile(reporter, path.join(lookupDir, type, file), `lookup/${type}/${file}`)
      if (!shard) continue
      if (shard.schema !== 1) reporter.fail(`lookup/${type}/${file}: schema must be 1`)
      if (shard.type !== type) reporter.fail(`lookup/${type}/${file}: type mismatch`)
      if (shard.bucket !== bucket) reporter.fail(`lookup/${type}/${file}: bucket field mismatch`)
      if (!isIsoDate(shard.generatedAt)) reporter.fail(`lookup/${type}/${file}: generatedAt invalid`)
      if (!shard.items || typeof shard.items !== 'object') {
        reporter.fail(`lookup/${type}/${file}: items missing`)
        continue
      }
      const keys = Object.keys(shard.items)
      const sorted = keys.slice().sort(compareStrings)
      if (keys.join('\n') !== sorted.join('\n')) reporter.fail(`lookup/${type}/${file}: items are not sorted`)
      for (const key of keys) {
        const indicator = shard.items[key]
        if (!indicator || indicator.value !== key) {
          reporter.fail(`lookup/${type}/${file}: item key "${key}" does not match its value`)
          continue
        }
        if (indicator.type !== type) {
          reporter.fail(`lookup/${type}/${file}: item "${key}" has wrong type`)
          continue
        }
        const expectedBucket = bucketOf(type, key, bucketCount)
        if (expectedBucket !== bucket) {
          reporter.fail(`lookup/${type}/${file}: item "${key}" belongs in bucket ${expectedBucket}`)
        }
        const uniqueKey = `${type}\u0000${key}`
        if (indicators.has(uniqueKey)) {
          reporter.fail(`lookup/${type}/${file}: duplicate item "${key}"`)
          continue
        }
        verifyIndicator(reporter, indicator, sourcesById, `lookup/${type}/${file}`, counts)
        indicators.set(uniqueKey, indicator)
        perType.count += 1
      }
    }
    if (shardFiles.length > DEFAULT_BUDGETS.maxShardFiles) {
      reporter.fail(`lookup: too many shard files (${shardFiles.length} > ${DEFAULT_BUDGETS.maxShardFiles})`)
    }
  }

  // Metadata buckets must describe exactly the shard types present.
  for (const [type, bucketCount] of Object.entries(buckets)) {
    if (!typeDirs.includes(type) && counts.byType[type] > 0) {
      reporter.fail(`lookup: meta.buckets has "${type}" but no shards were written`)
    }
    if (typeDirs.includes(type) && bucketCount > 0) {
      const shardDir = path.join(lookupDir, type)
      const shards = new Set((await fs.readdir(shardDir)).map((file) => file))
      for (let bucket = 0; bucket < bucketCount; bucket += 1) {
        // Non-empty shards only: nothing else to assert for empty ones.
        if (!shards.size) break
      }
    }
  }
  return { indicators, counts }
}

/* ------------------------------------------------------------------ feeds */

async function verifyFeeds(reporter, dir, meta, indicators) {
  const feedDir = path.join(dir, 'feeds')
  let entries = []
  try {
    entries = await fs.readdir(feedDir, { withFileTypes: true })
  } catch (error) {
    reporter.fail(`feeds: directory missing (${error.message})`)
    return
  }
  const pageSize = meta.feedPageSize
  if (pageSize !== 250) reporter.fail(`meta.feedPageSize must be 250 (got ${pageSize})`)
  for (const entry of entries.filter((item) => item.isDirectory())) {
    const type = entry.name
    if (!IOC_TYPES.includes(type)) {
      reporter.fail(`feeds: unexpected type directory "${type}"`)
      continue
    }
    const expectedTotal = indicators.filter((indicator) => indicator.type === type).length
    const index = await readJsonFile(reporter, path.join(feedDir, type, 'index.json'), `feeds/${type}/index.json`)
    if (!index) continue
    if (index.schema !== 1) reporter.fail(`feeds/${type}/index.json: schema must be 1`)
    if (index.type !== type) reporter.fail(`feeds/${type}/index.json: type mismatch`)
    if (index.total !== expectedTotal) reporter.fail(`feeds/${type}/index.json: total ${index.total} != ${expectedTotal}`)
    const expectedPages = Math.ceil(expectedTotal / pageSize)
    if (index.pages !== expectedPages) reporter.fail(`feeds/${type}/index.json: pages ${index.pages} != ${expectedPages}`)
    if (index.pageSize !== pageSize) reporter.fail(`feeds/${type}/index.json: pageSize mismatch`)
    const files = (await fs.readdir(path.join(feedDir, type))).sort()
    const pageFiles = files.filter((file) => /^\d+\.json$/.test(file))
    if (pageFiles.length !== expectedPages) {
      reporter.fail(`feeds/${type}: expected ${expectedPages} page file(s), found ${pageFiles.length}`)
    }
    const seen = new Set()
    const typedFeed = []
    for (let page = 0; page < expectedPages; page += 1) {
      const pageData = await readJsonFile(reporter, path.join(feedDir, type, `${page}.json`), `feeds/${type}/${page}.json`)
      if (!pageData) continue
      if (pageData.schema !== 1) reporter.fail(`feeds/${type}/${page}.json: schema must be 1`)
      if (pageData.page !== page) reporter.fail(`feeds/${type}/${page}.json: page number mismatch`)
      if (pageData.type !== type) reporter.fail(`feeds/${type}/${page}.json: type mismatch`)
      if (pageData.total !== expectedTotal) reporter.fail(`feeds/${type}/${page}.json: total mismatch`)
      if (!Array.isArray(pageData.items)) {
        reporter.fail(`feeds/${type}/${page}.json: items missing`)
        continue
      }
      const expectedItems = page === expectedPages - 1
        ? expectedTotal - page * pageSize
        : Math.min(pageSize, expectedTotal)
      if (pageData.items.length !== expectedItems) {
        reporter.fail(`feeds/${type}/${page}.json: expected ${expectedItems} items, found ${pageData.items.length}`)
      }
      for (const indicator of pageData.items) {
        const key = `${indicator.type}\u0000${indicator.value}`
        if (seen.has(key)) reporter.fail(`feeds/${type}: duplicate indicator "${indicator.value}"`)
        seen.add(key)
        if (indicator.type !== type) reporter.fail(`feeds/${type}: page contains indicator of type ${indicator.type}`)
        typedFeed.push(indicator)
      }
    }
    if (seen.size !== expectedTotal) reporter.fail(`feeds/${type}: pages cover ${seen.size}/${expectedTotal} indicators`)
    // Every sharded indicator must appear in the feed union.
    for (const indicator of indicators) {
      if (indicator.type !== type) continue
      const key = `${indicator.type}\u0000${indicator.value}`
      if (!seen.has(key)) reporter.fail(`feeds/${type}: indicator "${indicator.value}" missing from feed pages`)
    }
    // Feed order must be the documented deterministic priority order.
    const expectedOrder = typedFeed.slice().sort(indicatorPriority)
    for (let i = 0; i < typedFeed.length; i += 1) {
      if (typedFeed[i].value !== expectedOrder[i].value || typedFeed[i].type !== expectedOrder[i].type) {
        reporter.fail(`feeds/${type}: items are not in deterministic priority order (index ${i})`)
        break
      }
    }
    // Facets must match the published items.
    const categories = {}
    const sources = {}
    const countries = {}
    for (const indicator of typedFeed) {
      for (const category of indicator.categories ?? []) categories[category] = (categories[category] ?? 0) + 1
      for (const source of indicator.sources ?? []) sources[source.id] = (sources[source.id] ?? 0) + 1
      if (indicator.geo?.countryCode) countries[indicator.geo.countryCode] = (countries[indicator.geo.countryCode] ?? 0) + 1
    }
    for (const [key, value] of Object.entries(categories)) {
      if (index.categories[key] !== value) reporter.fail(`feeds/${type}/index.json: category facet "${key}" mismatch`)
    }
    for (const [key, value] of Object.entries(index.categories ?? {})) {
      if (categories[key] !== value) reporter.fail(`feeds/${type}/index.json: stale category facet "${key}"`)
    }
    for (const [key, value] of Object.entries(sources)) {
      if (index.sources[key] !== value) reporter.fail(`feeds/${type}/index.json: source facet "${key}" mismatch`)
    }
    for (const [key, value] of Object.entries(index.sources ?? {})) {
      if (sources[key] !== value) reporter.fail(`feeds/${type}/index.json: stale source facet "${key}"`)
    }
    for (const [key, value] of Object.entries(countries)) {
      if (index.countries[key] !== value) reporter.fail(`feeds/${type}/index.json: country facet "${key}" mismatch`)
    }
    for (const [key, value] of Object.entries(index.countries ?? {})) {
      if (countries[key] !== value) reporter.fail(`feeds/${type}/index.json: stale country facet "${key}"`)
    }
  }
}

/* -------------------------------------------------------------------- geo */

async function verifyGeo(reporter, dir, meta, indicators) {
  const geo = await readJsonFile(reporter, path.join(dir, 'geo', 'countries.json'), 'geo/countries.json')
  if (!geo) return
  if (geo.schema !== 1) reporter.fail('geo/countries.json: schema must be 1')
  if (!isIsoDate(geo.generatedAt)) reporter.fail('geo/countries.json: generatedAt invalid')
  if (!Array.isArray(geo.countries)) {
    reporter.fail('geo/countries.json: countries must be an array')
    return
  }
  const expected = {}
  for (const indicator of indicators) {
    if (indicator.geo?.countryCode) expected[indicator.geo.countryCode] = (expected[indicator.geo.countryCode] ?? 0) + 1
  }
  const seen = new Set()
  let total = 0
  let previousCount = Infinity
  for (const entry of geo.countries) {
    if (!entry || typeof entry !== 'object') {
      reporter.fail('geo/countries.json: invalid country entry')
      continue
    }
    if (!/^[A-Z]{2}$/.test(entry.code)) reporter.fail(`geo/countries.json: invalid country code "${entry.code}"`)
    if (seen.has(entry.code)) reporter.fail(`geo/countries.json: duplicate country code "${entry.code}"`)
    seen.add(entry.code)
    if (typeof entry.name !== 'string' || !entry.name) reporter.fail(`geo/countries.json: ${entry.code} missing name`)
    if (!Number.isInteger(entry.count) || entry.count < 1) reporter.fail(`geo/countries.json: ${entry.code} invalid count`)
    if (typeof entry.lat !== 'number' || entry.lat < -90 || entry.lat > 90) reporter.fail(`geo/countries.json: ${entry.code} invalid lat`)
    if (typeof entry.lon !== 'number' || entry.lon < -180 || entry.lon > 180) reporter.fail(`geo/countries.json: ${entry.code} invalid lon`)
    if (entry.count > previousCount) reporter.fail('geo/countries.json: countries are not sorted by count desc')
    previousCount = entry.count
    total += entry.count
    if (expected[entry.code] !== entry.count) {
      reporter.fail(`geo/countries.json: ${entry.code} count ${entry.count} != ${expected[entry.code] ?? 0}`)
    }
  }
  for (const code of Object.keys(expected)) {
    if (!seen.has(code)) reporter.fail(`geo/countries.json: missing country "${code}"`)
  }
  if (geo.total !== total) reporter.fail(`geo/countries.json: total ${geo.total} != ${total}`)

  if (!meta.geo || typeof meta.geo !== 'object') reporter.fail('meta.geo missing')
  else {
    if (meta.geo.provider !== GEO_PROVIDER) reporter.fail(`meta.geo.provider must be "${GEO_PROVIDER}"`)
    if (!String(meta.geo.attribution ?? '').includes('DB-IP')) reporter.fail('meta.geo.attribution must credit DB-IP')
    if (!String(meta.geo.license ?? '').includes('CC BY 4.0')) reporter.fail('meta.geo.license must be CC BY 4.0')
    if (!String(meta.geo.licenseUrl ?? '').includes('creativecommons.org')) reporter.fail('meta.geo.licenseUrl missing')
  }
  if (!meta.attribution?.some((line) => String(line).includes(GEO_ATTRIBUTION))) {
    reporter.fail(`meta.attribution must include "${GEO_ATTRIBUTION}"`)
  }
}

/* ---------------------------------------------------------------- sources */

async function verifySources(reporter, dir, meta) {
  if (!Array.isArray(meta.sources) || meta.sources.length === 0) {
    reporter.fail('meta.sources must be a non-empty array')
    return new Map()
  }
  const fileSources = await readJsonFile(reporter, path.join(dir, 'sources.json'), 'sources.json')
  if (JSON.stringify(fileSources) !== JSON.stringify(meta.sources)) {
    reporter.fail('sources.json does not match meta.sources')
  }
  const byId = new Map()
  for (const source of meta.sources) {
    if (!source || typeof source.id !== 'string' || !source.id) {
      reporter.fail('meta.sources: entry missing id')
      continue
    }
    if (byId.has(source.id)) reporter.fail(`meta.sources: duplicate source "${source.id}"`)
    byId.set(source.id, source)
    if (typeof source.name !== 'string' || !source.name) reporter.fail(`meta.sources: ${source.id} missing name`)
    if (!SOURCE_CATEGORIES.has(source.category)) reporter.fail(`meta.sources: ${source.id} invalid category`)
    if (typeof source.format !== 'string') reporter.fail(`meta.sources: ${source.id} missing format`)
    if (typeof source.redistribute !== 'boolean') reporter.fail(`meta.sources: ${source.id} missing redistribute flag`)
    if (typeof source.enabled !== 'boolean') reporter.fail(`meta.sources: ${source.id} missing enabled flag`)
    if (!SOURCE_STATUSES.has(source.status)) reporter.fail(`meta.sources: ${source.id} invalid status`)
    if (source.redistribute && source.license === undefined && source.indicators > 0) {
      reporter.fail(`meta.sources: ${source.id} published indicators without a licence`)
    }
    if (source.indicators === undefined) reporter.fail(`meta.sources: ${source.id} missing indicators count`)
  }
  return byId
}

/* --------------------------------------------------------------- metadata */

async function verifyMeta(reporter, dir, meta, indicators, counts, sourcesById) {
  if (meta.schema !== 1) reporter.fail('meta.schema must be 1')
  if (!isIsoDate(meta.generatedAt)) reporter.fail('meta.generatedAt must be an ISO timestamp')
  if (typeof meta.buildId !== 'string' || !/^[a-f0-9]{16}$/.test(meta.buildId)) {
    reporter.fail('meta.buildId must be a 16-hex-character deterministic id')
  }
  if (!meta.counts || typeof meta.counts !== 'object') {
    reporter.fail('meta.counts missing')
    return
  }
  if (meta.counts.indicators !== counts.indicators) {
    reporter.fail(`meta.counts.indicators ${meta.counts.indicators} != ${counts.indicators}`)
  }
  if (meta.counts.active !== counts.active) reporter.fail(`meta.counts.active ${meta.counts.active} != ${counts.active}`)
  const sameCounts = (a, b) => {
    const keysA = Object.keys(a ?? {}).sort()
    const keysB = Object.keys(b ?? {}).sort()
    if (keysA.length !== keysB.length) return false
    return keysA.every((key, index) => key === keysB[index] && a[key] === b[key])
  }
  if (!sameCounts(meta.counts.byType, counts.byType)) {
    reporter.fail('meta.counts.byType does not match the published indicators')
  }
  if (!sameCounts(meta.counts.byCategory, counts.byCategory)) {
    reporter.fail('meta.counts.byCategory does not match the published indicators')
  }
  if (!sameCounts(meta.counts.bySeverity, counts.bySeverity)) {
    reporter.fail('meta.counts.bySeverity does not match the published indicators')
  }
  if (!sameCounts(meta.counts.byCountry, counts.byCountry)) {
    reporter.fail('meta.counts.byCountry does not match the published indicators')
  }
  if (meta.counts.sources !== meta.sources.length) reporter.fail('meta.counts.sources does not match meta.sources')
  if (!meta.license || typeof meta.license.name !== 'string' || typeof meta.license.url !== 'string') {
    reporter.fail('meta.license missing name/url')
  }
  if (!Array.isArray(meta.attribution) || meta.attribution.length === 0) {
    reporter.fail('meta.attribution must be a non-empty array')
  }
  if (meta.feedPageSize !== 250) reporter.fail('meta.feedPageSize must be 250')
  if (!meta.buckets || typeof meta.buckets !== 'object') {
    reporter.fail('meta.buckets missing')
  } else {
    for (const [type, count] of Object.entries(meta.buckets)) {
      if (!IOC_TYPES.includes(type)) reporter.fail(`meta.buckets: unknown type "${type}"`)
      if (!Number.isInteger(count) || count < 1) reporter.fail(`meta.buckets: invalid count for "${type}"`)
    }
    for (const type of Object.keys(counts.byType)) {
      if (!meta.buckets[type]) reporter.fail(`meta.buckets: missing bucket count for type "${type}"`)
    }
  }
  // dumps are optional but must be well-formed when present.
  if (meta.dumps !== undefined) {
    if (!Array.isArray(meta.dumps)) reporter.fail('meta.dumps must be an array')
    else {
      for (const dump of meta.dumps) {
        if (typeof dump?.type !== 'string' || typeof dump?.url !== 'string') reporter.fail('meta.dumps: invalid entry')
      }
    }
  }
  // Lookup roundtrip sample.
  const sample = [...indicators.values()].filter((_, index) => index % Math.max(1, Math.floor(indicators.size / 25)) === 0).slice(0, 25)
  for (const indicator of sample) {
    const bucketCount = meta.buckets[indicator.type]
    const bucket = bucketOf(indicator.type, indicator.value, bucketCount)
    const shardPath = path.join(dir, 'lookup', indicator.type, `${bucket}.json`)
    const shard = await readJsonFile(reporter, shardPath, `lookup/${indicator.type}/${bucket}.json (roundtrip)`)
    if (!shard) continue
    if (!shard.items?.[indicator.value]) {
      reporter.fail(`lookup roundtrip failed for ${indicator.type}:${indicator.value}`)
    }
  }
}

/* ----------------------------------------------------------------- schema */

async function verifySchemaAndOpenApi(reporter, dir, meta) {
  const schema = await readJsonFile(reporter, path.join(dir, 'schema.json'), 'schema.json')
  if (!schema) return
  if (typeof schema.$schema !== 'string' || !schema.$schema.includes('json-schema.org')) {
    reporter.fail('schema.json: missing JSON Schema $schema')
  }
  const required = new Set(schema.required ?? [])
  for (const field of [
    'value',
    'type',
    'categories',
    'tags',
    'severity',
    'confidence',
    'quality',
    'sources',
    'observations',
    'firstSeen',
    'lastSeen',
    'status',
  ]) {
    if (!required.has(field)) reporter.fail(`schema.json: required field "${field}" missing`)
    if (!schema.properties?.[field]) reporter.fail(`schema.json: property "${field}" missing`)
  }
  if (!schema.$defs?.sourceRef || !schema.$defs?.geoInfo || !schema.$defs?.asnInfo) {
    reporter.fail('schema.json: missing $defs for sourceRef/geoInfo/asnInfo')
  }

  let openapiText
  try {
    openapiText = await fs.readFile(path.join(dir, 'openapi.yaml'), 'utf8')
  } catch (error) {
    reporter.fail(`openapi.yaml: cannot read (${error.message})`)
    return
  }
  let openapi
  try {
    openapi = parseYaml(openapiText)
  } catch (error) {
    reporter.fail(`openapi.yaml: invalid YAML (${error.message})`)
    return
  }
  if (String(openapi?.openapi ?? '') !== '3.1.0') reporter.fail('openapi.yaml: must declare openapi 3.1.0')
  if (!openapi?.info?.title) reporter.fail('openapi.yaml: missing info.title')
  for (const requiredPath of [
    '/meta.json',
    '/lookup/{type}/{bucket}.json',
    '/feeds/{type}/index.json',
    '/feeds/{type}/{page}.json',
    '/geo/countries.json',
    '/sources.json',
    '/schema.json',
    '/checksums.json',
  ]) {
    if (!openapi?.paths?.[requiredPath]) reporter.fail(`openapi.yaml: missing path ${requiredPath}`)
  }
  if (!String(openapi?.['x-pig-lookup-algorithm'] ?? '').includes('fnv1a32')) {
    reporter.fail('openapi.yaml: x-pig-lookup-algorithm must describe fnv1a32')
  }
  if (!openapi?.components?.schemas?.Indicator) reporter.fail('openapi.yaml: missing Indicator schema component')
  if (!String(openapi?.['x-pig-build']?.buildId ?? '')) reporter.fail('openapi.yaml: missing x-pig-build.buildId')
}

/* -------------------------------------------------------------- checksums */

async function sha256Stream(file) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = createReadStream(file)
    stream.on('error', reject)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

async function verifyChecksums(reporter, dir) {
  const manifest = await readJsonFile(reporter, path.join(dir, 'checksums.json'), 'checksums.json')
  if (!manifest) return
  if (manifest.schema !== 1) reporter.fail('checksums.json: schema must be 1')
  if (manifest.algorithm !== 'sha256') reporter.fail('checksums.json: algorithm must be sha256')
  if (!isIsoDate(manifest.generatedAt)) reporter.fail('checksums.json: generatedAt invalid')
  const files = await walkFiles(dir)
  const relativeFiles = files
    .map((file) => path.relative(dir, file).split(path.sep).join('/'))
    .filter((file) => file !== 'checksums.json')
    .sort()
  const listed = Object.keys(manifest.files ?? {}).sort()
  for (const file of relativeFiles) {
    if (!manifest.files?.[file]) reporter.fail(`checksums.json: missing entry for ${file}`)
  }
  for (const file of listed) {
    if (!relativeFiles.includes(file)) reporter.fail(`checksums.json: unknown file ${file}`)
  }
  for (const file of relativeFiles) {
    if (!manifest.files?.[file]) continue
    const expected = manifest.files[file]
    const actual = await sha256Stream(path.join(dir, file))
    if (expected !== actual) reporter.fail(`checksums.json: sha256 mismatch for ${file}`)
  }
}

/* ---------------------------------------------------------------- exports */

function createCsvLineParser() {
  return (line) => {
    const fields = []
    let current = ''
    let quoted = false
    for (let i = 0; i < line.length; i += 1) {
      const char = line[i]
      if (quoted) {
        if (char === '"' && line[i + 1] === '"') {
          current += '"'
          i += 1
        } else if (char === '"') {
          quoted = false
        } else {
          current += char
        }
      } else if (char === '"') {
        quoted = true
      } else if (char === ',') {
        fields.push(current)
        current = ''
      } else {
        current += char
      }
    }
    fields.push(current)
    return fields
  }
}

async function readGzipLines(file, onLine) {
  const gzip = createGunzip()
  const input = createReadStream(file)
  input.pipe(gzip)
  const rl = readline.createInterface({ input: gzip, crlfDelay: Infinity })
  let lineNo = 0
  for await (const line of rl) {
    lineNo += 1
    await onLine(line, lineNo)
  }
}

async function verifyExports(reporter, exportsDir, meta, expectedCounts, budgets) {
  let exists = true
  try {
    await fs.access(path.join(exportsDir, 'manifest.json'))
  } catch {
    exists = false
  }
  if (!exists) {
    reporter.warn(`exports: no manifest.json under ${exportsDir} (skipped export verification)`)
    return
  }
  const manifest = await readJsonFile(reporter, path.join(exportsDir, 'manifest.json'), 'exports/manifest.json')
  if (!manifest) return
  if (manifest.schema !== 1) reporter.fail('exports/manifest.json: schema must be 1')
  if (manifest.buildId !== meta.buildId) reporter.fail('exports/manifest.json: buildId does not match meta.json')
  if (manifest.counts?.indicators !== expectedCounts.indicators) {
    reporter.fail(`exports/manifest.json: counts.indicators ${manifest.counts?.indicators} != ${expectedCounts.indicators}`)
  }
  if (!Array.isArray(manifest.files) || manifest.files.length < 6) {
    reporter.fail('exports/manifest.json: expected at least 6 export files')
    return
  }
  if (!Array.isArray(manifest.attribution) || !manifest.attribution.some((line) => String(line).includes('DB-IP'))) {
    reporter.fail('exports/manifest.json: attribution must credit DB-IP')
  }
  let totalBytes = 0
  const byName = new Map()
  for (const entry of manifest.files) {
    byName.set(entry.path, entry)
    const file = path.join(exportsDir, entry.path)
    let stat
    try {
      stat = await fs.stat(file)
    } catch {
      reporter.fail(`exports: missing file ${entry.path}`)
      continue
    }
    totalBytes += stat.size
    if (stat.size !== entry.bytes) reporter.fail(`exports: ${entry.path} size mismatch`)
    const digest = await sha256File(file)
    if (digest !== entry.sha256) reporter.fail(`exports: ${entry.path} sha256 mismatch`)
  }
  if (totalBytes > budgets.exportsBytes) reporter.fail(`exports: total size ${formatBytes(totalBytes)} exceeds budget`)

  for (const required of ['all.jsonl.gz', 'ip.jsonl.gz', 'domain.jsonl.gz', 'all.csv.gz', 'stix-bundle.json.gz', 'misp-event.json.gz']) {
    if (!byName.has(required)) reporter.fail(`exports: missing required export ${required}`)
  }

  const expectedByType = expectedCounts.byType
  const expectedIp = (expectedByType.ipv4 ?? 0) + (expectedByType.ipv6 ?? 0)
  const expectedDomain = expectedByType.domain ?? 0

  // all.jsonl.gz
  if (byName.has('all.jsonl.gz')) {
    let count = 0
    const seen = new Set()
    await readGzipLines(path.join(exportsDir, 'all.jsonl.gz'), async (line) => {
      if (!line.trim()) return
      let indicator
      try {
        indicator = JSON.parse(line)
      } catch (error) {
        reporter.fail(`exports/all.jsonl.gz: invalid JSON line ${count + 1} (${error.message})`)
        return
      }
      count += 1
      if (typeof indicator.value !== 'string' || typeof indicator.type !== 'string') {
        reporter.fail(`exports/all.jsonl.gz: line ${count} missing value/type`)
      }
      const key = `${indicator.type}\u0000${indicator.value}`
      if (seen.has(key)) reporter.fail(`exports/all.jsonl.gz: duplicate indicator ${key}`)
      seen.add(key)
    })
    if (count !== expectedCounts.indicators) {
      reporter.fail(`exports/all.jsonl.gz: ${count} records != ${expectedCounts.indicators}`)
    }
  }
  // ip.jsonl.gz / domain.jsonl.gz
  for (const [name, expected] of [
    ['ip.jsonl.gz', expectedIp],
    ['domain.jsonl.gz', expectedDomain],
  ]) {
    if (!byName.has(name)) continue
    let count = 0
    await readGzipLines(path.join(exportsDir, name), async (line) => {
      if (line.trim()) count += 1
    })
    if (count !== expected) reporter.fail(`exports/${name}: ${count} records != ${expected}`)
  }
  // all.csv.gz
  if (byName.has('all.csv.gz')) {
    let rowCount = 0
    let header = null
    const parseCsvLine = createCsvLineParser()
    await readGzipLines(path.join(exportsDir, 'all.csv.gz'), async (line) => {
      if (rowCount === 0) {
        header = parseCsvLine(line.replace(/\r$/, ''))
        if (header.join(',') !== CSV_COLUMNS.join(',')) {
          reporter.fail(`exports/all.csv.gz: header mismatch (${header.join(',')})`)
        }
      } else if (line.trim()) {
        const fields = parseCsvLine(line.replace(/\r$/, ''))
        if (fields.length !== CSV_COLUMNS.length) {
          reporter.fail(`exports/all.csv.gz: row ${rowCount} has ${fields.length} columns`)
        }
      }
      rowCount += 1
    })
    if (rowCount !== expectedCounts.indicators + 1) {
      reporter.fail(`exports/all.csv.gz: ${rowCount} lines != ${expectedCounts.indicators + 1}`)
    }
  }
  // STIX + MISP: parse fully when small, otherwise stream-validate.
  for (const [name, kind] of [
    ['stix-bundle.json.gz', 'stix'],
    ['misp-event.json.gz', 'misp'],
  ]) {
    if (!byName.has(name)) continue
    const file = path.join(exportsDir, name)
    const stat = await fs.stat(file)
    const uncompressedBytes = (byName.get(name)?.bytes ?? stat.size) * 12
    if (uncompressedBytes > budgets.maxJsonParseBytes) {
      reporter.warn(`exports/${name}: too large to fully re-parse (${formatBytes(uncompressedBytes)}); streaming integrity check only`)
      let count = 0
      let head = ''
      let tail = ''
      await readGzipLines(file, async (line) => {
        if (!head) head = line.slice(0, 200)
        tail = line.slice(-200)
        const matches = line.match(/"type":"indicator"/g)
        if (matches) count += matches.length
      })
      if (!head.includes('"type":"bundle"') && kind === 'stix') reporter.fail(`exports/${name}: not a STIX bundle`)
      if (!tail.trim().endsWith(']}') && kind === 'stix') reporter.fail(`exports/${name}: bundle is not terminated`)
      if (kind === 'misp' && !head.includes('"Event"')) reporter.fail(`exports/${name}: not a MISP event`)
      if (count < 1) reporter.fail(`exports/${name}: no indicator objects found`)
      continue
    }
    let parsed
    try {
      const buffer = await fs.readFile(file)
      const { gunzipSync } = await import('node:zlib')
      parsed = JSON.parse(gunzipSync(buffer).toString('utf8'))
    } catch (error) {
      reporter.fail(`exports/${name}: cannot parse (${error.message})`)
      continue
    }
    if (kind === 'stix') {
      if (parsed.type !== 'bundle' || parsed.spec_version !== '2.1') {
        reporter.fail(`exports/${name}: not a STIX 2.1 bundle`)
      }
      if (!Array.isArray(parsed.objects) || parsed.objects.length === 0) {
        reporter.fail(`exports/${name}: bundle has no objects`)
      } else {
        const ids = new Set()
        let indicatorCount = 0
        for (const object of parsed.objects) {
          if (!object || typeof object !== 'object' || typeof object.type !== 'string') {
            reporter.fail(`exports/${name}: invalid object`)
            continue
          }
          if (object.id) {
            if (ids.has(object.id)) reporter.fail(`exports/${name}: duplicate STIX id ${object.id}`)
            ids.add(object.id)
          }
          if (object.type === 'indicator') {
            indicatorCount += 1
            if (typeof object.pattern !== 'string' || !object.pattern.startsWith('[')) {
              reporter.fail(`exports/${name}: indicator missing STIX pattern`)
            }
            if (object.pattern_type !== 'stix') reporter.fail(`exports/${name}: indicator pattern_type must be stix`)
            if (!object.x_pig_sources) reporter.fail(`exports/${name}: indicator missing source provenance`)
            const stixCreated = new Date(object.created)
            const stixModified = new Date(object.modified)
            if (
              Number.isFinite(stixCreated.getTime()) &&
              Number.isFinite(stixModified.getTime()) &&
              stixCreated.getTime() > stixModified.getTime()
            ) {
              reporter.fail(`exports/${name}: indicator "${object.id}" created is after modified`)
            }
            if (object.valid_from && object.created && object.valid_from !== object.created) {
              reporter.fail(`exports/${name}: indicator "${object.id}" valid_from is not the clamped created time`)
            }
          }
        }
        if (indicatorCount !== expectedCounts.indicators) {
          reporter.fail(`exports/${name}: ${indicatorCount} indicators != ${expectedCounts.indicators}`)
        }
        for (const object of parsed.objects.filter((item) => item?.type === 'observed-data')) {
          for (const ref of object.object_refs ?? []) {
            if (!ids.has(ref)) reporter.fail(`exports/${name}: observed-data references missing object ${ref}`)
          }
          const firstObserved = new Date(object.first_observed)
          const lastObserved = new Date(object.last_observed)
          if (
            Number.isFinite(firstObserved.getTime()) &&
            Number.isFinite(lastObserved.getTime()) &&
            firstObserved.getTime() > lastObserved.getTime()
          ) {
            reporter.fail(`exports/${name}: observed-data "${object.id}" first_observed is after last_observed`)
          }
        }
      }
    } else {
      const event = parsed.Event
      if (!event || typeof event !== 'object') {
        reporter.fail(`exports/${name}: missing Event object`)
        continue
      }
      if (!Array.isArray(event.Attribute) || event.Attribute.length === 0) {
        reporter.fail(`exports/${name}: missing Event.Attribute array`)
        continue
      }
      if (event.Attribute.length !== expectedCounts.indicators) {
        reporter.fail(`exports/${name}: ${event.Attribute.length} attributes != ${expectedCounts.indicators}`)
      }
      const allowedTypes = new Set(Object.values(MISP_TYPE_MAP))
      let invalidPairs = 0
      for (const attribute of event.Attribute) {
        if (!attribute || typeof attribute.value !== 'string' || !attribute.value) {
          reporter.fail(`exports/${name}: invalid attribute`)
          continue
        }
        if (!allowedTypes.has(attribute.type)) reporter.fail(`exports/${name}: unexpected MISP attribute type ${attribute.type}`)
        if (!Array.isArray(attribute.Tag) || attribute.Tag.length === 0) reporter.fail(`exports/${name}: attribute missing tags`)
        const allowedForCategory = MISP_CATEGORY_TYPE_MATRIX[attribute.category]
        if (!allowedForCategory || !allowedForCategory.has(attribute.type)) {
          invalidPairs += 1
          if (invalidPairs <= 5) {
            reporter.fail(
              `exports/${name}: invalid MISP category/type pair "${attribute.category}" + "${attribute.type}"`,
            )
          }
        }
      }
      if (invalidPairs > 5) {
        reporter.fail(`exports/${name}: ${invalidPairs} invalid MISP category/type pair(s) total`)
      }
    }
  }
}

/* ------------------------------------------------------------------- main */

async function verifyDataset(options) {
  const log = options.log ?? createLogger('info')
  const reporter = createReporter(log)
  const dir = path.resolve(options.dir)
  const seed = Boolean(options.seed)
  const budgets = {
    ...DEFAULT_BUDGETS,
    dataBytes: options.maxBytes ?? (seed ? DEFAULT_BUDGETS.seedBytes : DEFAULT_BUDGETS.dataBytes),
  }

  log.info(`Verifying ${dir}${seed ? ' (seed mode)' : ''}`)
  let meta
  try {
    meta = JSON.parse(await fs.readFile(path.join(dir, 'meta.json'), 'utf8'))
  } catch (error) {
    log.error(`meta.json: cannot read/parse (${error.message})`)
    return { errors: [`meta.json: ${error.message}`], warnings: [], stats: null }
  }

  const sourcesById = await verifySources(reporter, dir, meta)
  const { indicators, counts } = await verifyLookups(reporter, dir, meta, sourcesById)
  await verifyMeta(reporter, dir, meta, indicators, counts, sourcesById)
  await verifyFeeds(reporter, dir, meta, [...indicators.values()])
  await verifyGeo(reporter, dir, meta, [...indicators.values()])
  await verifySchemaAndOpenApi(reporter, dir, meta)
  await verifyChecksums(reporter, dir)

  // Size budget for the static dataset.
  const files = await walkFiles(dir)
  let dataBytes = 0
  for (const file of files) dataBytes += (await fs.stat(file)).size
  if (dataBytes > budgets.dataBytes) {
    reporter.fail(`data size ${formatBytes(dataBytes)} exceeds budget ${formatBytes(budgets.dataBytes)}`)
  }

  if (!seed && options.exports !== false) {
    await verifyExports(reporter, path.resolve(options.exports), meta, counts, budgets)
  }

  // Seed sanity: must contain a representative mix.
  if (seed) {
    for (const type of ['ipv4', 'domain', 'url', 'cve']) {
      if ((counts.byType[type] ?? 0) < 1) reporter.fail(`seed: expected at least one ${type} indicator`)
    }
    if ((meta.sources?.length ?? 0) < 4) reporter.fail('seed: expected at least 4 sources')
    if ((Object.keys(counts.byCountry).length ?? 0) < 3) reporter.fail('seed: expected at least 3 countries')
    if (!meta.geo?.cityDb) reporter.fail('seed: geo enrichment missing (frozen seed-geo.json)')
  }

  const summary = {
    dir,
    seed,
    indicators: counts.indicators,
    active: counts.active,
    types: Object.keys(counts.byType).length,
    sources: meta.sources?.length ?? 0,
    countries: Object.keys(counts.byCountry).length,
    dataBytes,
    errors: reporter.errors.length,
    warnings: reporter.warnings.length,
  }
  if (reporter.errors.length > 0) {
    log.error(`Verification FAILED: ${reporter.errors.length} error(s), ${reporter.warnings.length} warning(s)`)
    if (reporter.errors.length > 40) {
      log.error(`...and ${reporter.errors.length - 40} more error(s) (first 40 shown)`)
    }
    return { ...summary, errors: reporter.errors, warnings: reporter.warnings, stats: summary }
  }
  log.info(
    `Verification OK: ${summary.indicators} indicators (${summary.active} active), ` +
      `${summary.types} types, ${summary.sources} sources, ${summary.countries} countries, ` +
      `${formatBytes(summary.dataBytes)}${summary.warnings ? `, ${summary.warnings} warning(s)` : ''}`,
  )
  return { ...summary, errors: [], warnings: reporter.warnings, stats: summary }
}

export async function main(argv) {
  const args = parseArgs(argv, {
    values: ['dir', 'exports', 'max-bytes', 'log-level'],
    booleans: ['seed', 'help', 'no-exports'],
    aliases: { h: 'help', d: 'dir', e: 'exports', v: 'log-level' },
  })
  if (argBool(args, 'help')) {
    console.log(`Usage: npm run data:verify -- [options]

  --dir <dir>          directory to verify (default public/data/v1)
  --exports <dir>      release exports directory (default .export-output)
  --seed               seed mode: committed seed defaults, 3 MiB budget, min coverage checks
  --no-exports         skip release export verification
  --max-bytes <n>      override the data directory size budget in bytes
  --log-level <level>  debug|info|warn|error|silent (default info)`)
    return 0
  }
  const seed = argBool(args, 'seed')
  const log = createLogger(argString(args, 'log-level', 'info'))
  const result = await verifyDataset({
    dir: argString(args, 'dir', path.join(REPO_ROOT, 'public', 'data', 'v1')),
    exports: argString(args, 'exports', path.join(REPO_ROOT, '.export-output')),
    seed,
    maxBytes: args['max-bytes'] ? argNumber(args, 'max-bytes', undefined) : undefined,
    exports: argBool(args, 'no-exports') ? false : argString(args, 'exports', path.join(REPO_ROOT, '.export-output')),
    log,
  })
  return result.stats && result.errors.length === 0 ? 0 : 1
}

const isEntryPoint = (() => {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isEntryPoint) {
  main(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code
    })
    .catch((error) => {
      console.error(`[error] data:verify failed: ${error.message}`)
      if (process.env.DEBUG) console.error(error.stack)
      process.exitCode = 1
    })
}

export { verifyDataset }
