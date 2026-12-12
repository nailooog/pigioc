#!/usr/bin/env node
/**
 * Pig IOC static data builder (stage 2).
 *
 * Pipeline:
 *   load `.crawl-output/` observations + source catalog
 *     -> canonicalize & validate (drop invalid with statistics)
 *     -> drop sources with redistribute: false (record exclusions)
 *     -> merge observations across sources
 *     -> classify threat categories / severity / family
 *     -> geo + ASN enrichment (DB-IP Lite)
 *     -> confidence/quality/status scoring (TTL expiry)
 *     -> quality gates, per-source and global caps
 *     -> write lookup shards, feed pages, geo map, sources, meta, schema,
 *        OpenAPI, README and checksums
 *     -> write release exports (JSONL/CSV/STIX/MISP + manifest)
 *
 * Outputs are deterministic for a fixed `--now` timestamp, which is what lets
 * the committed seed be reproducible and byte-comparable in tests.
 *
 * Usage:
 *   npm run data:build
 *   npm run data:build -- --max-indicators 50000 --include-expired
 *   npm run data:build -- --require-geo --resolve-domains
 */
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  IOC_TYPES,
  TYPE_RANK,
  defang,
  detectType,
  normalizeValue,
} from '../lib/canonical.mjs'
import { validate } from '../lib/validate.mjs'
import { mergeObservations } from '../lib/dedupe.mjs'
import { classify } from '../lib/classify.mjs'
import { scoreIndicator } from '../lib/score.mjs'
import { adaptiveBucketCount, bucketOf } from '../lib/bucket.mjs'
import { createGeoEnricher } from '../lib/geo.mjs'
import { writeExports } from '../lib/export/index.mjs'
import { buildIndicatorSchema } from './indicator-schema.mjs'
import { buildOpenApi } from './openapi.mjs'
import { countryCentroid } from './country-centroids.mjs'
import { STRUCTURED_FORMATS } from './source-reliability.mjs'
import {
  DEFAULT_CLASSIFICATION_RULES,
  STRONG_EVIDENCE_CATEGORIES,
  STRONG_EVIDENCE_TAGS,
} from './classification-rules.mjs'
import {
  argBool,
  argNumber,
  argString,
  compareStrings,
  createLogger,
  eachJsonLine,
  ensureDir,
  fileSize,
  formatBytes,
  parseArgs,
  parseDate,
  readJsonSafe,
  removeDir,
  sha256File,
  walkFiles,
  writeFileAtomic,
  writeJsonAtomic,
} from '../lib/util.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..', '..')

/** Fixed timestamp used by `--seed` builds (deterministic committed dataset). */
export const SEED_NOW = '2026-12-12T00:00:00.000Z'

/** Publication licence summary for the aggregated dataset. */
export const DATASET_LICENSE = {
  name: 'Per-source open licences (CC0-1.0, CC-BY-4.0/SA-4.0, MIT, public domain); see sources.json',
  url: 'https://github.com/nailooog/pigioc/blob/main/docs/DATA-MODEL.md#licensing',
}

/** Deployment URL of the static API (GitHub Pages default). */
export const DATA_BASE_URL = 'https://nailooog.github.io/pigioc/data/v1'

/** Feed page size (frozen by the contract). */
export const FEED_PAGE_SIZE = 250

/** DB-IP 2026-12 build epoch frozen into the deterministic seed (`seed-geo.json`). */
export const SEED_GEO_UPDATED_AT = '2026-12-01T02:42:46.000Z'

/** Default build budgets (see docs/METHODOLOGY.md). */
export const BUILD_DEFAULTS = {
  maxIndicators: 150_000,
  perSourceMax: 20_000,
  minQuality: 12,
  minConfidence: 5,
  maxRelated: 8,
  sizeBudgetBytes: 900 * 1024 * 1024,
  seedMaxIndicators: 3_000,
}

/* ------------------------------------------------------------------ stats */

function createStats() {
  return {
    observations: { lines: 0, parsed: 0, rejected: 0 },
    normalization: { accepted: 0, dropped: {} },
    redistribution: { excludedObservations: 0, excludedSources: new Set() },
    merge: { indicators: 0, multiSource: 0, totalObservations: 0 },
    scoring: { whitelisted: 0, expiredDropped: 0, belowQuality: 0, allowlistConflicts: 0 },
    caps: { selected: 0, truncated: false },
    geo: { enriched: 0, countries: new Set(), unresolved: 0 },
    sources: { catalog: 0, contributing: 0 },
  }
}

function bump(map, key, amount = 1) {
  map[key] = (map[key] ?? 0) + amount
}

/* ------------------------------------------------------------- input load */

/** Read the effective source catalog from `.crawl-output/sources.json`. */
async function loadSourceCatalog(inputDir, log) {
  const candidates = [path.join(inputDir, 'sources.json'), path.join(inputDir, 'catalog.json')]
  for (const file of candidates) {
    const catalog = await readJsonSafe(file)
    if (Array.isArray(catalog)) return catalog
    if (catalog && Array.isArray(catalog.sources)) return catalog.sources
  }
  log.warn(
    `No source catalog found in ${inputDir} (expected sources.json). ` +
      'Observations from unknown sources are treated as redistribution-disabled and will not be published.',
  )
  return []
}

/** Read the crawler run summary (`run.json`), tolerating failures. */
async function loadRunSummary(inputDir) {
  const summary = await readJsonSafe(path.join(inputDir, 'run.json'))
  if (summary && typeof summary === 'object' && Array.isArray(summary.sources)) return summary
  return null
}

/** Resolve the effective metadata for a source id. */
function resolveSource(id, catalogById, observation) {
  const known = catalogById.get(id)
  if (known) return known
  if (!observation) return null
  return {
    id,
    name: observation.sourceName ?? id,
    category: observation.sourceCategory,
    homepage: observation.sourceUrl,
    feedUrl: observation.feedUrl,
    format: observation.format ?? 'unknown',
    enabled: true,
    redistribute: observation.redistribute === true,
    license: typeof observation.license === 'object' ? observation.license?.name : observation.license,
    licenseUrl: observation.license?.url,
    attribution: observation.attribution,
  }
}

/**
 * Build a "strong evidence" flag from a single observation. Curated benign
 * infrastructure is only kept when the source itself supplied strong malicious
 * evidence (allowlist policy, docs/METHODOLOGY.md).
 */
const ALLOWLIST_STRONG_CATEGORIES = new Set(
  [...STRONG_EVIDENCE_CATEGORIES].filter((category) => category !== 'exploit'),
)

function observationHasStrongEvidence(observation) {
  // Only indicator-specific malicious evidence exempts a curated benign
  // infrastructure entry from filtering. Source-level advisory tags such as
  // "vulnerability"/"exploit" are not evidence that (e.g.) an OS vendor update
  // domain is malicious, so `exploit` is deliberately excluded here.
  const tags = (observation.tags ?? []).map((tag) => String(tag).toLowerCase())
  const categories = (observation.categories ?? []).map((category) => String(category).toLowerCase())
  if ((observation.confidenceHint ?? 0) >= 80) return true
  if (categories.some((category) => ALLOWLIST_STRONG_CATEGORIES.has(category))) return true
  if (tags.some((tag) => STRONG_EVIDENCE_TAGS.has(tag) && !['exploit'].includes(tag))) return true
  return false
}

function normalizeTimestamp(value, fallback) {
  const date = parseDate(value)
  if (date) return date.toISOString()
  return fallback ?? null
}

function sanitizeTags(tags, max = 32) {
  if (!Array.isArray(tags)) return []
  const clean = []
  for (const tag of tags) {
    if (typeof tag !== 'string') continue
    const normalized = tag.trim().toLowerCase()
    if (!normalized || normalized.length > 64) continue
    if (!clean.includes(normalized)) clean.push(normalized)
    if (clean.length >= max) break
  }
  return clean
}

function sanitizeCategories(categories) {
  if (!Array.isArray(categories)) return []
  return [...new Set(categories.filter((category) => typeof category === 'string' && category))]
}

/**
 * Normalize a raw observation.
 * @returns {{observation: object|null, reason?: string, typeHintMismatch?: boolean}}
 */
function normalizeObservation(raw, { catalogById, now }) {
  if (!raw || typeof raw !== 'object') return { observation: null, reason: 'not-an-object' }
  const sourceId = typeof raw.sourceId === 'string' ? raw.sourceId.trim() : ''
  if (!sourceId) return { observation: null, reason: 'missing-source-id' }
  if (typeof raw.value !== 'string' || raw.value.trim() === '') {
    return { observation: null, reason: 'missing-value' }
  }
  const observedAt = normalizeTimestamp(raw.observedAt, null)
  if (!observedAt) return { observation: null, reason: 'missing-observed-at' }
  if (parseDate(observedAt).getTime() > now.getTime() + 36 * 60 * 60 * 1000) {
    return { observation: null, reason: 'observed-at-in-future' }
  }

  let typeResult = null
  let typeHintMismatch = false
  const hinted = typeof raw.type === 'string' && IOC_TYPES.includes(raw.type) ? raw.type : null
  if (hinted) {
    const normalized = normalizeValue(hinted, raw.value)
    if (normalized.ok) typeResult = { type: normalized.type, value: normalized.value, confidence: 100 }
    else typeHintMismatch = true
  }
  if (!typeResult) {
    const detected = detectType(raw.value)
    if (!detected.type || detected.confidence < 60) {
      return { observation: null, reason: `unrecognized:${detected.reason ?? 'low-confidence'}` }
    }
    typeResult = detected
  }

  const source = resolveSource(sourceId, catalogById, raw)
  if (!source || source.redistribute !== true) {
    return {
      observation: null,
      reason: 'redistribution-excluded',
      excludedSource: source?.id ?? sourceId,
    }
  }

  const firstSeen = normalizeTimestamp(raw.firstSeen, observedAt)
  const lastSeen = normalizeTimestamp(raw.lastSeen, observedAt)
  const validation = validate(typeResult.type, typeResult.value, {
    allowlistMode: 'reject',
    allowlistEvidence: observationHasStrongEvidence(raw) ? 'strong' : 'weak',
  })
  if (!validation.valid) {
    return { observation: null, reason: validation.reason ?? 'invalid' }
  }

  const format = typeof source.format === 'string' ? source.format : 'unknown'
  const licenseValue =
    typeof source.license === 'object' && source.license !== null ? source.license.name : source.license
  const cves = []
  for (const cve of Array.isArray(raw.cves) ? raw.cves : []) {
    const normalized = normalizeValue('cve', cve)
    if (normalized.ok) cves.push(normalized.value)
  }

  const observation = {
    type: typeResult.type,
    value: typeResult.value,
    sourceId,
    sourceName: typeof source.name === 'string' ? source.name : sourceId,
    sourceCategory: typeof source.category === 'string' ? source.category : raw.sourceCategory,
    sourceUrl: typeof source.homepage === 'string' ? source.homepage : raw.sourceUrl,
    feedUrl: typeof raw.feedUrl === 'string' ? raw.feedUrl : source.feedUrl,
    license: typeof licenseValue === 'string' ? licenseValue : undefined,
    observedAt,
    firstSeen,
    lastSeen,
    tags: sanitizeTags(raw.tags),
    categories: sanitizeCategories(raw.categories),
    family: typeof raw.family === 'string' && raw.family.trim() ? raw.family.trim() : undefined,
    cves,
    context: typeof raw.context === 'string' ? raw.context.slice(0, 300) : undefined,
    confidenceHint: Number.isFinite(raw.confidenceHint)
      ? Math.min(100, Math.max(0, Math.round(raw.confidenceHint)))
      : undefined,
    structured: STRUCTURED_FORMATS.has(format),
    allowlisted: validation.allowlisted === true,
  }
  return { observation, typeHintMismatch, allowlisted: validation.allowlisted === true }
}

/* ----------------------------------------------------------- source refs */

function buildSourceRef(source) {
  const ref = { id: source.id }
  if (source.name) ref.name = source.name
  if (source.category) ref.category = source.category
  if (source.url) ref.url = source.url
  if (source.feedUrl) ref.feedUrl = source.feedUrl
  if (source.firstSeen) ref.firstSeen = source.firstSeen
  if (source.lastSeen) ref.lastSeen = source.lastSeen
  if (Number.isFinite(source.confidence)) ref.confidence = source.confidence
  if (source.license) ref.license = source.license
  return ref
}

/* -------------------------------------------------------------- artifacts */

function indicatorPriority(a, b) {
  // Curated/high-priority sources survive the global publication cap.
  if (a.priority !== b.priority) return a.priority ? -1 : 1
  if (a.quality !== b.quality) return b.quality - a.quality
  if (a.confidence !== b.confidence) return b.confidence - a.confidence
  const lastA = a.lastSeen ?? ''
  const lastB = b.lastSeen ?? ''
  if (lastA !== lastB) return compareStrings(lastB, lastA)
  const typeRank = (TYPE_RANK[a.type] ?? 99) - (TYPE_RANK[b.type] ?? 99)
  if (typeRank !== 0) return typeRank
  return compareStrings(a.value, b.value)
}

function cleanIndicatorForJson(indicator) {
  const output = {
    value: indicator.value,
    type: indicator.type,
    defanged: indicator.defanged,
    categories: indicator.categories,
    tags: indicator.tags,
    severity: indicator.severity,
    confidence: indicator.confidence,
    quality: indicator.quality,
    sources: indicator.sources,
    observations: indicator.observations,
    firstSeen: indicator.firstSeen,
    lastSeen: indicator.lastSeen,
    status: indicator.status,
  }
  if (indicator.geo) output.geo = indicator.geo
  if (indicator.asn) output.asn = indicator.asn
  if (indicator.cves?.length) output.cves = indicator.cves
  if (indicator.family) output.family = indicator.family
  if (indicator.related?.length) output.related = indicator.related
  return output
}

async function writeLookupShards(outDir, generatedAt, published, countsByType) {
  const buckets = {}
  for (const type of IOC_TYPES) {
    const count = countsByType[type] ?? 0
    if (count === 0) continue
    buckets[type] = adaptiveBucketCount(type, count)
  }
  const shardDir = path.join(outDir, 'lookup')
  for (const [type, bucketCount] of Object.entries(buckets)) {
    const typed = published.filter((indicator) => indicator.type === type)
    const shards = new Map()
    for (const indicator of typed) {
      const index = bucketOf(type, indicator.value, bucketCount)
      if (!shards.has(index)) shards.set(index, [])
      shards.get(index).push(indicator)
    }
    for (const [bucket, items] of shards) {
      items.sort((a, b) => compareStrings(a.value, b.value))
      const itemsObject = {}
      for (const indicator of items) itemsObject[indicator.value] = indicator
      await ensureDir(path.join(shardDir, type))
      await writeJsonAtomic(
        path.join(shardDir, type, `${bucket}.json`),
        {
          schema: 1,
          type,
          bucket,
          generatedAt,
          items: itemsObject,
        },
        0,
      )
    }
  }
  return buckets
}

async function writeFeeds(outDir, generatedAt, published, countsByType) {
  const feedRoot = path.join(outDir, 'feeds')
  for (const type of IOC_TYPES) {
    const count = countsByType[type] ?? 0
    if (count === 0) continue
    const typed = published.filter((indicator) => indicator.type === type).sort(indicatorPriority)
    const pages = Math.ceil(typed.length / FEED_PAGE_SIZE)
    const categories = {}
    const sources = {}
    const countries = {}
    for (const indicator of typed) {
      for (const category of indicator.categories ?? []) bump(categories, category)
      for (const source of indicator.sources ?? []) bump(sources, source.id)
      if (indicator.geo?.countryCode) bump(countries, indicator.geo.countryCode)
    }
    await ensureDir(path.join(feedRoot, type))
    await writeJsonAtomic(
      path.join(feedRoot, type, 'index.json'),
      {
        schema: 1,
        type,
        total: typed.length,
        pages,
        pageSize: FEED_PAGE_SIZE,
        generatedAt,
        categories,
        sources,
        countries,
      },
      0,
    )
    for (let page = 0; page < pages; page += 1) {
      const items = typed.slice(page * FEED_PAGE_SIZE, (page + 1) * FEED_PAGE_SIZE)
      await writeJsonAtomic(
        path.join(feedRoot, type, `${page}.json`),
        {
          schema: 1,
          type,
          page,
          pageSize: FEED_PAGE_SIZE,
          total: typed.length,
          generatedAt,
          items,
        },
        0,
      )
    }
  }
}

async function writeCountryStats(outDir, generatedAt, published) {
  const counts = new Map()
  const names = new Map()
  for (const indicator of published) {
    const code = indicator.geo?.countryCode
    if (!code) continue
    counts.set(code, (counts.get(code) ?? 0) + 1)
    if (!names.has(code) && indicator.geo?.country) names.set(code, indicator.geo.country)
  }
  const countries = [...counts.entries()]
    .map(([code, count]) => {
      const centroid = countryCentroid(code)
      return {
        code,
        name: centroid?.name ?? names.get(code) ?? code,
        count,
        lat: centroid?.lat ?? 0,
        lon: centroid?.lon ?? 0,
      }
    })
    .sort((a, b) => (b.count - a.count) || compareStrings(a.code, b.code))
  const total = countries.reduce((sum, entry) => sum + entry.count, 0)
  await ensureDir(path.join(outDir, 'geo'))
  await writeJsonAtomic(
    path.join(outDir, 'geo', 'countries.json'),
    { schema: 1, generatedAt, total, countries },
    0,
  )
  return countries
}

function publicSourceInfo({ source, runStatus, indicators, excluded }) {
  const info = {
    id: source.id,
    name: source.name ?? source.id,
    category: source.category ?? 'open-ioc',
    format: typeof source.format === 'string' ? source.format : 'unknown',
    redistribute: source.redistribute === true,
    enabled: source.enabled !== false,
    status:
      runStatus?.status ??
      source.status ??
      (source.enabled === false ? 'disabled' : excluded ? 'skipped' : 'ok'),
    indicators: indicators ?? 0,
  }
  if (source.homepage) info.homepage = source.homepage
  if (source.feedUrl ?? runStatus?.feedUrl) info.feedUrl = source.feedUrl ?? runStatus.feedUrl
  if (source.language) info.language = source.language
  if (source.license) info.license = typeof source.license === 'object' ? source.license.name : source.license
  if (source.licenseUrl ?? source.license?.url) info.licenseUrl = source.licenseUrl ?? source.license.url
  if (source.attribution) info.attribution = source.attribution
  if (runStatus?.lastRun ?? runStatus?.finishedAt) info.lastRun = runStatus.lastRun ?? runStatus.finishedAt
  if (runStatus?.lastSuccess ?? runStatus?.finishedAt) {
    info.lastSuccess = runStatus.lastSuccess ?? runStatus.finishedAt
  }
  if (runStatus?.error) info.error = runStatus.error
  if (excluded) {
    info.excluded = true
    info.exclusionReason = 'redistribution-disabled'
  }
  return info
}

async function writeChecksums(outDir, generatedAt) {
  const files = await walkFiles(outDir)
  const checksums = {}
  for (const file of files) {
    const relative = path.relative(outDir, file).split(path.sep).join('/')
    if (relative === 'checksums.json') continue
    checksums[relative] = await sha256File(file)
  }
  const manifest = {
    schema: 1,
    generatedAt,
    algorithm: 'sha256',
    files: checksums,
  }
  await writeJsonAtomic(path.join(outDir, 'checksums.json'), manifest, 0)
  return manifest
}

function buildReadme(meta, buckets, countries) {
  const lines = []
  lines.push('# Pig IOC static data (v1)')
  lines.push('')
  lines.push(`Build \`${meta.buildId}\` generated ${meta.generatedAt}.`)
  lines.push('')
  lines.push('This directory is a static, read-only API. Everything is JSON (or YAML for')
  lines.push('the OpenAPI description); full dumps are published on the `ioc-data` GitHub')
  lines.push('release. See [`docs/API.md`](https://github.com/nailooog/pigioc/blob/main/docs/API.md).')
  lines.push('')
  lines.push('## Contents')
  lines.push('')
  lines.push('| Path | Description |')
  lines.push('| --- | --- |')
  lines.push('| `meta.json` | counts, adaptive bucket counts, sources, geo provenance, licence |')
  lines.push('| `lookup/<type>/<bucket>.json` | exact-match lookup shards |')
  lines.push('| `feeds/<type>/index.json` | feed index and facets |')
  lines.push(`| \`feeds/<type>/<page>.json\` | ${meta.feedPageSize} indicators per page (0-based) |`)
  lines.push('| `geo/countries.json` | per-country counts and map centroids |')
  lines.push('| `sources.json` | source catalog with licence, attribution and health |')
  lines.push('| `schema.json` | JSON Schema for one indicator |')
  lines.push('| `openapi.yaml` | OpenAPI 3.1 description of this API |')
  lines.push('| `checksums.json` | SHA-256 for every file in this directory |')
  lines.push('')
  lines.push(`- indicators: **${meta.counts.indicators}** (${meta.counts.active} active)`)
  lines.push(`- sources: **${meta.counts.sources}**`)
  lines.push(`- countries with geolocated indicators: **${countries.length}**`)
  lines.push(`- geo: ${meta.geo.provider} — ${meta.geo.attribution} (${meta.geo.license})`)
  lines.push('')
  lines.push('## Lookup quickstart')
  lines.push('')
  lines.push('```js')
  lines.push("const value = '1.2.3.4'")
  lines.push("const type = 'ipv4'")
  lines.push("const meta = await (await fetch('meta.json')).json()")
  lines.push('let h = 0x811c9dc5')
  lines.push('for (const byte of new TextEncoder().encode(value)) {')
  lines.push('  h ^= byte')
  lines.push('  h = Math.imul(h, 0x01000193) >>> 0')
  lines.push('}')
  lines.push('const bucket = h % meta.buckets[type]')
  lines.push("const shard = await (await fetch(`lookup/${type}/${bucket}.json`)).json()")
  lines.push('const indicator = shard.items[value]')
  lines.push('```')
  lines.push('')
  lines.push('## Licences and attribution')
  lines.push('')
  for (const line of meta.attribution) lines.push(`- ${line}`)
  lines.push('')
  return lines.join('\n')
}

/* --------------------------------------------------------------- pipeline */

/**
 * Run the full build.
 *
 * @param {object} options
 * @returns {Promise<{meta: object, stats: object, buckets: object}>}
 */
export async function buildDataset(options = {}) {
  const log = options.log ?? createLogger(options.logLevel ?? 'info')
  const now = options.now instanceof Date ? options.now : new Date(options.now ?? Date.now())
  const inputDir = path.resolve(options.inputDir ?? '.crawl-output')
  const outDir = path.resolve(options.outDir ?? path.join(REPO_ROOT, 'public', 'data', 'v1'))
  const exportsDir = path.resolve(options.exportsDir ?? path.join(REPO_ROOT, '.export-output'))
  const geoDir = path.resolve(options.geoDir ?? path.join(REPO_ROOT, '.geo-cache'))
  const maxIndicators = Math.max(1, options.maxIndicators ?? BUILD_DEFAULTS.maxIndicators)
  const perSourceMax = Math.max(1, options.perSourceMax ?? BUILD_DEFAULTS.perSourceMax)
  const minQuality = options.minQuality ?? BUILD_DEFAULTS.minQuality
  const minConfidence = options.minConfidence ?? BUILD_DEFAULTS.minConfidence
  const includeExpired = options.includeExpired === true
  const includeWhitelisted = options.includeWhitelisted === true
  const writeExportsEnabled = options.exports !== false && !options.noExports
  const stats = createStats()

  if (outDir.length < 5) throw new Error(`Refusing to write to suspicious output path: ${outDir}`)

  log.info(`Pig IOC data build — ${now.toISOString()}`)
  log.info(`  input:   ${options.preloaded ? '(preloaded fixture)' : inputDir}`)
  log.info(`  output:  ${outDir}`)
  log.info(`  exports: ${writeExportsEnabled ? exportsDir : 'disabled'}`)
  log.info(`  geo:     ${geoDir}${options.requireGeo ? ' (required)' : ''}`)

  /* ---- load catalog + observations ---------------------------------- */
  const sourcesCatalog = options.preloaded?.sourcesCatalog ?? (await loadSourceCatalog(inputDir, log))
  const catalogById = new Map()
  for (const source of sourcesCatalog) {
    if (source && typeof source.id === 'string') catalogById.set(source.id, source)
  }
  stats.sources.catalog = sourcesCatalog.length
  // In preloaded/fixture mode the build must not depend on whatever happens to
  // be in `.crawl-output` on disk (that would make seed builds non-deterministic).
  const runSummary = options.preloaded ? options.preloaded.runSummary ?? null : await loadRunSummary(inputDir)
  const runStatusById = new Map()
  for (const status of runSummary?.sources ?? []) {
    if (status && typeof status.id === 'string') runStatusById.set(status.id, status)
  }

  /** @type {object[]} */
  const normalizedObservations = []
  const excludedBySource = new Map()
  const processObservation = (raw) => {
    stats.observations.lines += 1
    const result = normalizeObservation(raw, { catalogById, now })
    if (!result.observation) {
      stats.observations.rejected += 1
      bump(stats.normalization.dropped, result.reason ?? 'invalid')
      if (result.reason === 'redistribution-excluded') {
        stats.redistribution.excludedObservations += 1
        if (result.excludedSource) {
          stats.redistribution.excludedSources.add(result.excludedSource)
          excludedBySource.set(result.excludedSource, (excludedBySource.get(result.excludedSource) ?? 0) + 1)
        }
      }
      return
    }
    stats.observations.parsed += 1
    stats.normalization.accepted += 1
    normalizedObservations.push(result.observation)
  }

  if (options.preloaded?.observations) {
    for (const raw of options.preloaded.observations) processObservation(raw)
  } else {
    const rawFile = path.join(inputDir, 'raw.ndjson')
    const parsed = await eachJsonLine(rawFile, async (record) => processObservation(record))
    if (parsed.errors.length > 0) {
      stats.observations.rejected += parsed.errors.length
      for (const error of parsed.errors) bump(stats.normalization.dropped, 'invalid-json')
      log.warn(`Skipped ${parsed.errors.length} malformed JSONL line(s) in ${rawFile}`)
    }
  }
  log.info(
    `  observations: ${stats.observations.parsed} accepted, ${stats.observations.rejected} dropped ` +
      `(${stats.redistribution.excludedObservations} from ${stats.redistribution.excludedSources.size} redistribution-excluded source(s))`,
  )
  if (normalizedObservations.length === 0) {
    throw new Error('No usable observations — aborting build (refusing to publish an empty dataset)')
  }

  /* ---- merge -------------------------------------------------------- */
  const merged = mergeObservations(normalizedObservations, { maxRelated: BUILD_DEFAULTS.maxRelated })
  stats.merge.indicators = merged.length
  stats.merge.totalObservations = normalizedObservations.length
  stats.merge.multiSource = merged.filter((entry) => entry.sources.length > 1).length
  log.info(`  merged: ${merged.length} unique indicators (${stats.merge.multiSource} cross-source)`)

  /* ---- geo ---------------------------------------------------------- */
  const geoEnricher = createGeoEnricher({
    geoDir,
    requireGeo: Boolean(options.requireGeo),
    resolveDomains: Boolean(options.resolveDomains),
    domainLimit: options.domainLimit ?? 500,
    concurrency: options.resolveConcurrency ?? 8,
    timeoutMs: options.resolveTimeoutMs ?? 3000,
    resolver: options.resolver,
    readers: options.geoReaders,
    precomputedGeo: options.precomputedGeo ?? options.preloaded?.precomputedGeo,
    precomputedUpdatedAt: options.precomputedUpdatedAt ?? options.preloaded?.geoUpdatedAt,
  })
  const geoInit = await geoEnricher.init()
  for (const warning of geoInit.warnings) log.warn(warning)
  if (geoInit.available) {
    log.info(
      `  geo: DB-IP ${geoInit.warnings.length ? '(degraded) ' : ''}city+asn databases loaded` +
        (options.resolveDomains ? ', domain resolution enabled' : ''),
    )
  } else if (options.requireGeo) {
    throw new Error('Geo enrichment is required but no usable DB-IP database was found')
  } else {
    log.warn('Geo enrichment skipped — IP indicators will be published without geo/ASN data')
  }
  await geoEnricher.enrichAll(merged)
  const geoStats = geoEnricher.stats()
  const geoInfo = geoEnricher.geoInfo()
  stats.geo.enriched = geoStats.ipsGeolocated
  stats.geo.resolvedDomains = geoStats.domainsGeolocated

  /* ---- classify + score -------------------------------------------- */
  const prioritySourceIds = new Set(
    sourcesCatalog.filter((source) => source.priority === true).map((source) => source.id),
  )
  /** @type {object[]} */
  const candidates = []
  for (const entry of merged) {
    const primarySource = entry.sources[0]
    const classification = classify({
      type: entry.type,
      value: entry.value,
      tags: entry.tags,
      categories: entry.categories,
      contexts: entry.contexts,
      family: entry.family,
      cves: entry.cves,
      sourceId: primarySource?.id,
      sourceCategories: entry.sourceCategories,
    })
    const tags = [...new Set([...entry.tags, ...classification.tags].map((tag) => tag.toLowerCase()))].sort()
    const scored = scoreIndicator(
      {
        ...entry,
        categories: classification.categories,
        tags,
        contexts: entry.contexts,
        severity: classification.severity,
        extraction: entry.extraction,
      },
      { now },
    )
    const indicator = {
      value: entry.value,
      type: entry.type,
      defanged: defang(entry.value),
      categories: classification.categories,
      tags,
      severity: classification.severity,
      confidence: scored.confidence,
      quality: scored.quality,
      sources: entry.sources.map(buildSourceRef),
      observations: Math.max(1, entry.observations),
      firstSeen: entry.firstSeen ?? now.toISOString(),
      lastSeen: entry.lastSeen ?? entry.firstSeen ?? now.toISOString(),
      status: scored.status,
      cves: entry.cves,
      family: classification.family ?? undefined,
      related: entry.related,
    }
    if (entry.geo) indicator.geo = entry.geo
    if (entry.asn) indicator.asn = entry.asn
    if (entry.sources.some((source) => prioritySourceIds.has(source.id))) indicator.priority = true
    if (entry.allowlisted) {
      indicator.tags = [...new Set([...indicator.tags, 'allowlist-conflict'])].sort()
      stats.scoring.allowlistConflicts += 1
    }
    candidates.push(indicator)
  }

  /* ---- gates + caps ------------------------------------------------ */
  const candidatesAfterGates = []
  for (const indicator of candidates) {
    if (indicator.status === 'whitelisted') {
      stats.scoring.whitelisted += 1
      if (!includeWhitelisted) continue
    }
    if (indicator.status === 'expired') {
      if (!includeExpired) {
        stats.scoring.expiredDropped += 1
        continue
      }
    }
    if (indicator.quality < minQuality || indicator.confidence < minConfidence) {
      stats.scoring.belowQuality += 1
      continue
    }
    candidatesAfterGates.push(indicator)
  }

  candidatesAfterGates.sort(indicatorPriority)
  const sourceCapById = new Map()
  for (const source of sourcesCatalog) {
    const cap = Number.isFinite(source.maxRecords) ? source.maxRecords : perSourceMax
    sourceCapById.set(source.id, Math.max(1, Math.min(perSourceMax, cap)))
  }
  const selected = []
  const selectedKeys = new Set()
  const selectedCountBySource = new Map()
  const selectIndicator = (indicator) => {
    const key = `${indicator.type}:${indicator.value}`
    if (selectedKeys.has(key)) return false
    const primary = indicator.sources[0]?.id
    const cap = primary ? sourceCapById.get(primary) ?? perSourceMax : perSourceMax
    const used = primary ? selectedCountBySource.get(primary) ?? 0 : 0
    if (used >= cap) return false
    if (selected.length >= maxIndicators) {
      stats.caps.truncated = true
      return false
    }
    selected.push(indicator)
    selectedKeys.add(key)
    for (const source of indicator.sources) {
      selectedCountBySource.set(source.id, (selectedCountBySource.get(source.id) ?? 0) + 1)
    }
    return true
  }

  // Coverage guarantee: keep every candidate of small indicator types (URLs,
  // hashes, CVEs, IPv6, ...) before the cap is consumed by high-volume IP and
  // domain feeds. This prevents a large source expansion from silently removing
  // a whole indicator type (the regression gate rejects that).
  const typeTotals = new Map()
  for (const indicator of candidatesAfterGates) {
    typeTotals.set(indicator.type, (typeTotals.get(indicator.type) ?? 0) + 1)
  }
  const smallTypes = [...typeTotals.entries()]
    .filter(([, count]) => count <= 5000)
    .map(([type]) => type)
    .sort()
  for (const type of smallTypes) {
    for (const indicator of candidatesAfterGates) {
      if (indicator.type !== type) continue
      if (selected.length >= maxIndicators) break
      selectIndicator(indicator)
    }
  }
  // Global priority fill: curated entries (priority) first, then quality.
  for (const indicator of candidatesAfterGates) {
    if (selected.length >= maxIndicators) {
      stats.caps.truncated = true
      break
    }
    selectIndicator(indicator)
  }
  stats.caps.selected = selected.length
  if (stats.caps.truncated) {
    log.warn(
      `Global cap reached: ${candidatesAfterGates.length - selected.length} lower-priority indicators were not published (max ${maxIndicators})`,
    )
  }

  // Published records are stored in deterministic canonical order. Two orderings
  // are used: canonical (lookup shards) and priority (feed pages).
  const published = selected
    .slice()
    .sort((a, b) => {
      const typeRank = (TYPE_RANK[a.type] ?? 99) - (TYPE_RANK[b.type] ?? 99)
      if (typeRank !== 0) return typeRank
      return compareStrings(a.value, b.value)
    })

  const countsByType = {}
  const countsByCategory = {}
  const countsBySeverity = {}
  const countsByCountry = {}
  let activeCount = 0
  for (const indicator of published) {
    bump(countsByType, indicator.type)
    for (const category of indicator.categories) bump(countsByCategory, category)
    bump(countsBySeverity, indicator.severity)
    if (indicator.geo?.countryCode) bump(countsByCountry, indicator.geo.countryCode)
    if (indicator.status === 'active') activeCount += 1
  }
  const sourceIndicatorCounts = new Map()
  for (const indicator of published) {
    for (const source of indicator.sources) {
      sourceIndicatorCounts.set(source.id, (sourceIndicatorCounts.get(source.id) ?? 0) + 1)
    }
    // Only count real country codes: adding `undefined` for indicators without
    // geo inflated stats.geo.countries by one.
    const countryCode = indicator.geo?.countryCode
    if (countryCode) stats.geo.countries.add(countryCode)
  }
  stats.sources.contributing = sourceIndicatorCounts.size

  /* ---- source catalog output -------------------------------------- */
  const sourceInfos = []
  for (const source of sourcesCatalog) {
    const excluded = source.redistribute !== true
    sourceInfos.push(
      publicSourceInfo({
        source,
        runStatus: runStatusById.get(source.id),
        indicators: sourceIndicatorCounts.get(source.id) ?? 0,
        excluded,
      }),
    )
  }
  // Include contributing sources missing from the catalog (defensive).
  for (const id of sourceIndicatorCounts.keys()) {
    if (sourceInfos.some((info) => info.id === id)) continue
    const fallback = resolveSource(id, catalogById, null)
    if (!fallback) continue
    sourceInfos.push(publicSourceInfo({ source: fallback, runStatus: runStatusById.get(id), indicators: sourceIndicatorCounts.get(id) ?? 0, excluded: false }))
  }
  sourceInfos.sort((a, b) => compareStrings(a.id, b.id))

  const attribution = []
  const seenAttribution = new Set()
  if (geoInfo.attribution) {
    attribution.push(geoInfo.attribution)
    seenAttribution.add(geoInfo.attribution)
  }
  for (const info of sourceInfos) {
    // Excluded sources are tracked for transparency, but their attribution must
    // not be presented as covering this dataset.
    if (info.redistribute !== true) continue
    if (!info.attribution || seenAttribution.has(info.attribution)) continue
    seenAttribution.add(info.attribution)
    attribution.push(info.attribution)
  }

  const buildIdSeed = `${now.toISOString()}\n${published.map((indicator) => `${indicator.type}:${indicator.value}`).join('\n')}`
  const buildId = (await import('node:crypto'))
    .createHash('sha256')
    .update(buildIdSeed)
    .digest('hex')
    .slice(0, 16)
  const generatedAt = now.toISOString()

  const meta = {
    schema: 1,
    generatedAt,
    buildId,
    counts: {
      indicators: published.length,
      active: activeCount,
      byType: countsByType,
      byCategory: countsByCategory,
      bySeverity: countsBySeverity,
      byCountry: countsByCountry,
      sources: sourceInfos.length,
    },
    buckets: {},
    feedPageSize: FEED_PAGE_SIZE,
    sources: sourceInfos,
    geo: geoInfo,
    license: DATASET_LICENSE,
    attribution,
    stats: {
      observations: stats.observations.parsed,
      dropped: stats.observations.rejected,
      dropReasons: stats.normalization.dropped,
      mergeInput: stats.merge.indicators,
      multiSource: stats.merge.multiSource,
      redistribution: {
        sources: [...stats.redistribution.excludedSources].sort(),
        observations: stats.redistribution.excludedObservations,
      },
      qualityGate: {
        minQuality,
        minConfidence,
        expiredDropped: stats.scoring.expiredDropped,
        whitelistedExcluded: stats.scoring.whitelisted,
        belowQuality: stats.scoring.belowQuality,
      },
      caps: {
        maxIndicators,
        perSourceMax,
        selected: selected.length,
        truncated: stats.caps.truncated,
        candidates: candidatesAfterGates.length,
      },
      geo: {
        ipIndicators: stats.geo.enriched,
        domainsResolved: stats.geo.resolvedDomains,
        countries: stats.geo.countries.size,
      },
    },
  }

  /* ---- write artifacts -------------------------------------------- */
  await removeDir(outDir)
  await ensureDir(outDir)
  const buckets = await writeLookupShards(outDir, generatedAt, published, countsByType)
  meta.buckets = buckets
  log.info(
    `  artefacts: ${published.length} indicators in ${Object.values(buckets).reduce((sum, n) => sum + n, 0)} possible shards, ${Object.keys(buckets).length} types`,
  )
  await writeFeeds(outDir, generatedAt, published, countsByType)
  const countries = await writeCountryStats(outDir, generatedAt, published)
  await writeJsonAtomic(path.join(outDir, 'sources.json'), sourceInfos, 0)
  await writeJsonAtomic(path.join(outDir, 'schema.json'), buildIndicatorSchema({ generatedAt }), 0)
  await writeFileAtomic(
    path.join(outDir, 'openapi.yaml'),
    buildOpenApi({
      generatedAt,
      buildId,
      counts: meta.counts,
      buckets,
      feedPageSize: FEED_PAGE_SIZE,
      geo: geoInfo,
      license: DATASET_LICENSE,
      attribution,
      baseUrl: DATA_BASE_URL,
    }),
  )

  let exportManifest = null
  if (writeExportsEnabled) {
    log.info(`Writing release exports to ${exportsDir}`)
    await removeDir(exportsDir)
    exportManifest = await writeExports(published.map(cleanIndicatorForJson), {
      outDir: exportsDir,
      generatedAt,
      buildId,
      geoInfo,
      license: DATASET_LICENSE,
      sources: sourceInfos,
      log,
    })
    meta.dumps = exportManifest.files.map((file) => ({
      type: file.path,
      title: file.title,
      url: `https://github.com/nailooog/pigioc/releases/download/ioc-data/${file.path}`,
      format: file.format,
      bytes: file.bytes,
      sha256: file.sha256,
    }))
    await writeJsonAtomic(path.join(exportsDir, 'manifest.json'), exportManifest, 2)
  }

  await writeFileAtomic(path.join(outDir, 'README.md'), buildReadme(meta, buckets, countries))
  await writeJsonAtomic(path.join(outDir, 'meta.json'), meta, 0)
  await writeChecksums(outDir, generatedAt)

  const files = await walkFiles(outDir)
  let totalBytes = 0
  for (const file of files) totalBytes += await fileSize(file)
  log.info(`  files: ${files.length} (${formatBytes(totalBytes)}) under ${outDir}`)
  if (totalBytes > BUILD_DEFAULTS.sizeBudgetBytes) {
    log.warn(
      `Dataset size ${formatBytes(totalBytes)} exceeds the ${formatBytes(BUILD_DEFAULTS.sizeBudgetBytes)} budget — lower --max-indicators`,
    )
  }
  geoEnricher.close()

  return { meta, stats, buckets, exportManifest }
}

/* ------------------------------------------------------------------ seed */

/**
 * Load the curated seed fixture arrays (used by `--seed`):
 * observations, the source-catalog snapshot and the frozen geo/ASN enrichment
 * for seed IPs (so seed builds do not need the DB-IP databases).
 */
export async function loadSeedFixtures() {
  const observations = await readJsonSafe(path.join(HERE, 'seed-observations.json'))
  const sourcesCatalog = await readJsonSafe(path.join(HERE, 'seed-sources.json'))
  const precomputedGeo = (await readJsonSafe(path.join(HERE, 'seed-geo.json'))) ?? null
  if (!Array.isArray(observations)) throw new Error('scripts/data/seed-observations.json is missing or invalid')
  if (!Array.isArray(sourcesCatalog)) throw new Error('scripts/data/seed-sources.json is missing or invalid')
  return { observations, sourcesCatalog, precomputedGeo, geoUpdatedAt: SEED_GEO_UPDATED_AT }
}

/* -------------------------------------------------------------------- CLI */

const CLI_SPEC = {
  values: [
    'in',
    'out',
    'exports',
    'geo',
    'now',
    'max-indicators',
    'per-source-max',
    'min-quality',
    'min-confidence',
    'domain-limit',
    'log-level',
  ],
  booleans: [
    'seed',
    'include-expired',
    'require-geo',
    'resolve-domains',
    'no-exports',
    'help',
  ],
  aliases: { h: 'help', i: 'in', o: 'out', v: 'log-level' },
}

export async function main(argv) {
  const args = parseArgs(argv, CLI_SPEC)
  if (argBool(args, 'help')) {
    console.log(`Usage: npm run data:build -- [options]

  --in <dir>              crawl output directory (default .crawl-output)
  --out <dir>             artifact directory (default public/data/v1)
  --exports <dir>         release export directory (default .export-output)
  --geo <dir>             geo cache directory (default .geo-cache)
  --seed                  build the curated committed seed from scripts/data fixtures
  --now <iso>             fixed build timestamp (deterministic builds/tests)
  --max-indicators <n>    global cap (default ${BUILD_DEFAULTS.maxIndicators})
  --per-source-max <n>    per-source cap (default ${BUILD_DEFAULTS.perSourceMax})
  --min-quality <n>       drop indicators with quality below n (default ${BUILD_DEFAULTS.minQuality})
  --min-confidence <n>    drop indicators with confidence below n (default ${BUILD_DEFAULTS.minConfidence})
  --include-expired       publish expired indicators too
  --require-geo           fail when no usable geo database is available
  --resolve-domains       resolve A/AAAA for domains to geo-enrich them (bounded, off by default)
  --domain-limit <n>      max domains resolved when --resolve-domains is on (default 500)
  --no-exports            skip release export generation
  --log-level <level>     debug|info|warn|error|silent (default info)`)
    return 0
  }
  const log = createLogger(argString(args, 'log-level', 'info'))
  const seedMode = argBool(args, 'seed')
  const nowArg = argString(args, 'now', seedMode ? SEED_NOW : null)
  const now = nowArg ? new Date(nowArg) : new Date()
  if (!Number.isFinite(now.getTime())) throw new Error(`Invalid --now timestamp: ${nowArg}`)

  let preloaded
  let maxIndicators = argNumber(args, 'max-indicators', BUILD_DEFAULTS.maxIndicators)
  if (seedMode) {
    preloaded = await loadSeedFixtures()
    maxIndicators = argNumber(args, 'max-indicators', BUILD_DEFAULTS.seedMaxIndicators)
  }

  const defaultSeedDir = path.join(REPO_ROOT, 'public', 'data', 'v1')
  const outDir = argString(args, 'out', defaultSeedDir)
  if (!seedMode && path.resolve(outDir) === defaultSeedDir) {
    log.warn(
      'Writing a crawl dataset into the committed seed directory (public/data/v1). ' +
        'This is what the sync workflow does; for local experiments prefer --out <dir>, ' +
        'and run "npm run data:seed" afterwards to restore the deterministic committed seed.',
    )
  }

  const result = await buildDataset({
    preloaded,
    inputDir: argString(args, 'in', '.crawl-output'),
    outDir,
    exportsDir: argString(args, 'exports', path.join(REPO_ROOT, '.export-output')),
    geoDir: argString(args, 'geo', path.join(REPO_ROOT, '.geo-cache')),
    now,
    seed: seedMode,
    maxIndicators,
    perSourceMax: argNumber(args, 'per-source-max', BUILD_DEFAULTS.perSourceMax),
    minQuality: argNumber(args, 'min-quality', BUILD_DEFAULTS.minQuality),
    minConfidence: argNumber(args, 'min-confidence', BUILD_DEFAULTS.minConfidence),
    // Seed builds intentionally keep the expired examples used by the UI
    // (the committed seed must reproduce exactly).
    includeExpired: seedMode ? true : argBool(args, 'include-expired'),
    requireGeo: argBool(args, 'require-geo'),
    resolveDomains: argBool(args, 'resolve-domains'),
    domainLimit: argNumber(args, 'domain-limit', 500),
    noExports: argBool(args, 'no-exports'),
    log,
  })
  log.info(
    `Built ${result.meta.counts.indicators} indicators (${result.meta.counts.active} active), ` +
      `build ${result.meta.buildId}`,
  )
  return 0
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
      console.error(`[error] data:build failed: ${error.message}`)
      if (process.env.DEBUG) console.error(error.stack)
      process.exitCode = 1
    })
}

/** Re-exported for tests/tooling. */
export { normalizeObservation, resolveSource, cleanIndicatorForJson, indicatorPriority, os }
