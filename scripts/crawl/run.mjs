#!/usr/bin/env node
/**
 * Pig IOC crawler entry point.
 *
 * Loads the YAML source catalog, crawls the selected sources with bounded
 * concurrency and writes the `.crawl-output/` hand-off defined by
 * `docs/PIPELINE-CONTRACT.md`:
 *
 *  - `raw.ndjson`   one `RawObservation` per line,
 *  - `run.json`     `CrawlRunSummary` (per-source status, counts, degraded flag),
 *  - `sources.json` effective source catalog (configured fields + run health).
 *
 * Usage:
 *   npm run crawl -- [options]
 *   node scripts/crawl/run.mjs --source abusech-feodo-txt --limit 20
 *
 * Exit codes: 0 success, 1 error / strict-mode failure, 130 interrupted.
 */

import { mkdir, rename, writeFile } from 'node:fs/promises'
import path from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { HttpCache } from '../lib/cache.mjs'
import { createHttpClient, createLogger } from '../lib/http.mjs'
import {
  CATEGORIES,
  IOC_TYPES,
  MissingCredentialError,
  filterSources,
  loadSources,
  redactSecrets,
  resolveSourceRuntime,
} from '../lib/source-config.mjs'
import {
  extractIndicators,
  normalizeCve,
  normalizeValue,
  toIsoDate,
  truncateContext,
} from '../lib/extract.mjs'
import { parseSource, parserNeedsPrimary } from '../lib/parsers/index.mjs'

export const OUTPUT_DIR = '.crawl-output'
export const CACHE_DIR = '.crawl-cache'
export const SUMMARY_SCHEMA = 1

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

const LOG_LEVELS = ['silent', 'error', 'warn', 'info', 'debug']
const MAX_VALUE_LENGTH = 4096
const MAX_FEED_BYTES = 64 * 1024 * 1024
const MAX_TAGS = 30

export const USAGE = `Pig IOC crawler

Usage:
  npm run crawl -- [options]
  node scripts/crawl/run.mjs [options]

Source selection:
  --source <id[,id...]>     crawl only these source ids (repeatable)
  --category <name[,name]>  crawl only sources in these categories
                            (${CATEGORIES.join(', ')})

Limits and behaviour:
  --limit <n>               max records per source (sample / smoke runs)
  --max-records <n>         global cap on records written to raw.ndjson
  --concurrency <n>         number of sources crawled in parallel (default 4)
  --source-timeout <ms>     per-source wall-clock budget (default 180000)
  --strict                  exit 1 when any enabled source fails
  --dry-run                 validate and print the crawl plan, no network/writes
  --no-cache                bypass the .crawl-cache/ HTTP cache
  --out-dir <dir>           output directory (default ${OUTPUT_DIR})
  --cache-dir <dir>         cache directory (default ${CACHE_DIR})
  --log-level <level>       silent|error|warn|info|debug (default info)
  --help                    show this help

Environment:
  Credentials referenced by a source's "auth.env" field (or a \${ENV_VAR}
  template in its URL) are read from the process environment. Sources whose
  credentials are missing are reported as "skipped", never crawled.

Output:
  ${OUTPUT_DIR}/raw.ndjson   observations (RawObservation JSONL)
  ${OUTPUT_DIR}/run.json     CrawlRunSummary (health gate input)
  ${OUTPUT_DIR}/sources.json effective source catalog + health (IntelSourceInfo[])
`

/* -------------------------------------------------------------------------- */
/* CLI parsing                                                                */
/* -------------------------------------------------------------------------- */

const VALUE_FLAGS = new Set([
  'source',
  'category',
  'limit',
  'max-records',
  'concurrency',
  'source-timeout',
  'out-dir',
  'cache-dir',
  'log-level',
])

const BOOLEAN_FLAGS = new Set(['strict', 'dry-run', 'help', 'no-cache'])

function toInteger(value, name, errors, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  const numeric = Number(value)
  if (!Number.isInteger(numeric) || numeric < min || numeric > max) {
    errors.push(`--${name} expects an integer between ${min} and ${max} (got "${value}")`)
    return undefined
  }
  return numeric
}

/**
 * Parse CLI arguments. Never throws; returns `{options, errors}`.
 *
 * @param {string[]} argv
 * @returns {{options: object, errors: string[]}}
 */
export function parseArgs(argv = []) {
  const options = {
    sources: [],
    categories: [],
    limit: undefined,
    maxRecords: undefined,
    concurrency: 4,
    sourceTimeout: 180_000,
    strict: false,
    dryRun: false,
    help: false,
    useCache: true,
    outDir: OUTPUT_DIR,
    cacheDir: CACHE_DIR,
    logLevel: 'info',
  }
  const errors = []
  const args = [...argv]
  for (let index = 0; index < args.length; index += 1) {
    const raw = args[index]
    if (!raw.startsWith('--')) {
      errors.push(`unexpected argument "${raw}"`)
      continue
    }
    const equalsIndex = raw.indexOf('=')
    const name = (equalsIndex >= 0 ? raw.slice(2, equalsIndex) : raw.slice(2)).trim()
    let value = equalsIndex >= 0 ? raw.slice(equalsIndex + 1) : undefined
    if (VALUE_FLAGS.has(name)) {
      if (value === undefined) {
        index += 1
        value = args[index]
      }
      if (value === undefined || value.startsWith('--')) {
        errors.push(`--${name} requires a value`)
        continue
      }
      switch (name) {
        case 'source':
        case 'category':
          for (const item of value.split(',').map((part) => part.trim()).filter(Boolean)) {
            if (name === 'source') options.sources.push(item)
            else options.categories.push(item)
          }
          break
        case 'limit':
          options.limit = toInteger(value, name, errors)
          break
        case 'max-records':
          options.maxRecords = toInteger(value, name, errors)
          break
        case 'concurrency':
          options.concurrency = toInteger(value, name, errors, { min: 1, max: 16 })
          break
        case 'source-timeout':
          options.sourceTimeout = toInteger(value, name, errors, { min: 1_000, max: 3_600_000 })
          break
        case 'out-dir':
          options.outDir = value
          break
        case 'cache-dir':
          options.cacheDir = value
          break
        case 'log-level':
          if (!LOG_LEVELS.includes(value)) errors.push(`--log-level must be one of ${LOG_LEVELS.join(', ')}`)
          else options.logLevel = value
          break
        default:
          errors.push(`unknown option --${name}`)
      }
      continue
    }
    if (BOOLEAN_FLAGS.has(name)) {
      if (value !== undefined) {
        errors.push(`--${name} does not take a value`)
        continue
      }
      if (name === 'strict') options.strict = true
      else if (name === 'dry-run') options.dryRun = true
      else if (name === 'help') options.help = true
      else if (name === 'no-cache') options.useCache = false
      continue
    }
    errors.push(`unknown option --${name}`)
  }
  for (const category of options.categories) {
    if (!CATEGORIES.includes(category)) errors.push(`unknown category "${category}" (expected one of ${CATEGORIES.join(', ')})`)
  }
  return { options, errors }
}

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/** Run async workers over items with bounded concurrency. */
async function runPool(items, concurrency, worker) {
  const results = new Array(items.length)
  let nextIndex = 0
  const runners = []
  const size = Math.max(1, Math.min(concurrency, items.length))
  for (let runner = 0; runner < size; runner += 1) {
    runners.push(
      (async () => {
        for (;;) {
          const index = nextIndex
          nextIndex += 1
          if (index >= items.length) return
          results[index] = await worker(items[index], index)
        }
      })(),
    )
  }
  await Promise.all(runners)
  return results
}

/** Format a fixed-width table row. */
export function formatRow(cells, widths) {
  return cells.map((cell, index) => String(cell ?? '').padEnd(widths[index] ?? 0)).join('  ').trimEnd()
}

/** Column widths computed from header + rows. */
export function columnWidths(header, rows, max = 60) {
  return header.map((title, index) =>
    Math.min(max, Math.max(String(title).length, ...rows.map((row) => String(row[index] ?? '').length))),
  )
}

/** Truncate a string for table display. */
function truncate(value, max) {
  const text = String(value ?? '')
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

/** ISO timestamp helper bound to the run's clock. */
function isoNow(now) {
  return new Date(now()).toISOString()
}

/** Build a compact human-readable error from parser warnings. */
function warningSummary(warnings) {
  if (!Array.isArray(warnings) || warnings.length === 0) return undefined
  const first = warnings[0]
  const parts = [first.event, first.error ?? first.message ?? (first.url ? `url ${first.url}` : '')].filter(Boolean)
  const suffix = warnings.length > 1 ? ` (+${warnings.length - 1} more)` : ''
  return `${parts.join(': ')}${suffix}`.slice(0, 300)
}

/**
 * Convert intermediate parser records into `RawObservation` objects.
 *
 * @param {object[]} records
 * @param {object} context
 * @param {string} context.sourceId
 * @param {string} context.sourceCategory
 * @param {string} context.sourceUrl
 * @param {string} context.feedUrl
 * @param {string} context.observedAt
 * @param {number} context.cap
 * @param {string[]} [context.secrets]
 * @returns {{observations: object[], duplicates: number, invalid: number, capped: boolean}}
 */
export function recordsToObservations(records, context) {
  const observations = []
  const seen = new Set()
  let duplicates = 0
  let invalid = 0
  let capped = false
  for (const record of records) {
    if (observations.length >= context.cap) {
      capped = true
      break
    }
    if (!record || typeof record.value !== 'string') {
      invalid += 1
      continue
    }
    const rawValue = record.value.trim()
    if (rawValue.length === 0 || rawValue.length > MAX_VALUE_LENGTH) {
      invalid += 1
      continue
    }
    const normalized = normalizeValue(rawValue, { type: record.type, allowBenign: true })
    const key = normalized ? `${normalized.type}:${normalized.value}` : rawValue.toLowerCase()
    if (seen.has(key)) {
      duplicates += 1
      continue
    }
    seen.add(key)
    const type = IOC_TYPES.includes(record.type) ? record.type : undefined
    const firstSeen = toIsoDate(record.firstSeen)
    const lastSeen = toIsoDate(record.lastSeen)
    const tags = dedupeStrings(record.tags).slice(0, MAX_TAGS)
    // Category hints can come from the record itself, from classifier tags, or
    // from the source-level tags configured in YAML (e.g. an IP list tagged
    // `c2`/`botnet`). Merge them and drop the meaningless "other" placeholder
    // when something concrete is known.
    const categorySet = new Set(
      dedupeStrings(record.categories).filter((category) => THREAT_CATEGORIES.has(category)),
    )
    for (const tag of tags) {
      const normalized = tag.toLowerCase()
      if (THREAT_CATEGORIES.has(normalized) && normalized !== 'other') categorySet.add(normalized)
    }
    if (categorySet.size > 1 || (categorySet.size === 1 && !categorySet.has('other'))) categorySet.delete('other')
    const categories = [...categorySet]
    const cves = dedupeStrings((record.cves ?? []).map((cve) => normalizeCve(cve)).filter(Boolean)).slice(0, 20)
    const confidenceHint =
      typeof record.confidenceHint === 'number' && Number.isFinite(record.confidenceHint)
        ? Math.max(0, Math.min(100, Math.round(record.confidenceHint)))
        : undefined
    const observation = {
      sourceId: context.sourceId,
      sourceCategory: context.sourceCategory,
      sourceUrl: context.sourceUrl,
      feedUrl: redactSecrets(record.feedUrl ?? context.feedUrl, context.secrets ?? []),
      value: rawValue,
      observedAt: context.observedAt,
    }
    if (type) observation.type = type
    if (firstSeen) observation.firstSeen = firstSeen
    if (lastSeen) observation.lastSeen = lastSeen
    if (tags.length > 0) observation.tags = tags
    if (categories.length > 0) observation.categories = categories
    if (typeof record.family === 'string' && record.family.trim().length > 0) observation.family = record.family.trim().slice(0, 80)
    if (cves.length > 0) observation.cves = cves
    if (typeof record.context === 'string' && record.context.trim().length > 0) {
      observation.context = truncateContext(record.context, 300)
    }
    if (confidenceHint !== undefined) observation.confidenceHint = confidenceHint
    observations.push(observation)
  }
  return { observations, duplicates, invalid, capped }
}

function dedupeStrings(values) {
  const seen = new Set()
  const out = []
  for (const value of values ?? []) {
    if (typeof value !== 'string') continue
    const trimmed = value.trim()
    if (trimmed.length === 0) continue
    const key = trimmed.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(trimmed)
  }
  return out
}

/* -------------------------------------------------------------------------- */
/* Per-source crawl                                                           */
/* -------------------------------------------------------------------------- */

/**
 * Crawl one source and return its status plus observations.
 *
 * @param {object} source normalized source config
 * @param {object} context
 * @param {object} context.cache HttpCache instance
 * @param {object} context.logger root logger
 * @param {object} context.options parsed CLI options
 * @param {NodeJS.ProcessEnv} context.env
 * @param {Function} context.now clock returning Date
 * @param {AbortSignal} context.signal global cancellation signal
 * @param {Function} context.fetchImpl injectable fetch (tests)
 * @returns {Promise<{status: object, observations: object[], warnings: object[], duplicates: number, invalid: number}>}
 */
export async function crawlSource(source, context) {
  const { cache, logger: rootLogger, options, env, now, signal, fetchImpl } = context
  const startedAt = isoNow(now)
  const logger = rootLogger.child ? rootLogger.child({ source: source.id }) : rootLogger
  const warnings = []
  const warn = (event, fields = {}) => {
    const payload = { event, ...fields }
    warnings.push(payload)
    logger.warn(event, fields)
  }
  const status = {
    id: source.id,
    name: source.name,
    category: source.category,
    status: 'ok',
    startedAt,
    finishedAt: undefined,
    records: 0,
    requests: 0,
    bytes: 0,
    error: undefined,
    fallback: undefined,
  }
  if (source.enabled === false) {
    status.status = 'disabled'
    status.finishedAt = startedAt
    return { status, observations: [], warnings, duplicates: 0, invalid: 0 }
  }

  // Resolve credentials/URL templates.
  let runtime
  try {
    runtime = resolveSourceRuntime(source, env)
  } catch (error) {
    if (error instanceof MissingCredentialError) {
      status.status = 'skipped'
      status.finishedAt = isoNow(now)
      status.error = error.message
      logger.warn('source.skipped_missing_credential', { env: error.envName })
      return { status, observations: [], warnings, duplicates: 0, invalid: 0 }
    }
    throw error
  }

  const stats = { requests: 0, bytes: 0 }
  const cacheIdentity =
    runtime.secrets.length > 0 ? (url) => redactSecrets(url, runtime.secrets) : undefined
  const client = createHttpClient({
    cache,
    logger,
    headers: runtime.headers,
    timeoutMs: source.timeoutMs,
    retries: source.retries,
    rateLimitMs: source.rateLimitMs,
    useCache: options.useCache,
    stats,
    secrets: runtime.secrets,
    cacheIdentity,
    fetchImpl,
  })

  const controller = new AbortController()
  const onGlobalAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) controller.abort()
    else signal.addEventListener('abort', onGlobalAbort, { once: true })
  }
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, options.sourceTimeout ?? 180_000)

  const perSourceCap = options.limit !== undefined ? Math.min(options.limit, source.maxRecords) : source.maxRecords
  const fetchWrapped = (url, requestOptions = {}) =>
    client.fetchUrl(url, {
      encoding: requestOptions.encoding ?? source.encoding,
      timeoutMs: requestOptions.timeoutMs ?? source.timeoutMs,
      maxBytes: requestOptions.maxBytes,
      signal: requestOptions.signal ?? controller.signal,
      headers: requestOptions.headers,
      useCache: requestOptions.useCache,
    })

  const ctx = {
    source,
    options: source.options ?? {},
    url: runtime.url,
    logger,
    maxRecords: perSourceCap,
    warnings,
    warn,
    fetch: fetchWrapped,
    extractLine: (text) => extractIndicators(text, { max: 200 }),
    now: () => isoNow(now),
  }

  try {
    let primary = null
    if (parserNeedsPrimary(source.format)) {
      const response = await fetchWrapped(runtime.url, { maxBytes: MAX_FEED_BYTES })
      primary = {
        text: response.text,
        finalUrl: response.finalUrl,
        status: response.status,
        headers: response.headers,
        cached: response.cached,
      }
      if (response.cached === 'stale') {
        status.fallback = 'stale-cache'
        warn('source.stale_cache', { reason: response.staleReason ?? 'origin unreachable' })
      } else if (response.cached === 'revalidated' || response.cached === 'fresh') {
        logger.debug('source.cache', { cached: response.cached })
      }
    }
    ctx.primary = primary
    const records = await parseSource(ctx)
    const observedAt = isoNow(now)
    const feedUrl = primary?.finalUrl ?? runtime.url
    const sourceUrl = source.homepage ?? source.url
    const converted = recordsToObservations(records, {
      sourceId: source.id,
      sourceCategory: source.category,
      sourceUrl,
      feedUrl,
      observedAt,
      cap: perSourceCap,
      secrets: runtime.secrets,
    })
    status.records = converted.observations.length
    // Hitting the per-source cap is expected for large blocklists; log it but
    // do not degrade the source health.
    if (converted.capped) logger.info('source.record_cap', { cap: perSourceCap })
    if (converted.invalid > 0) logger.debug('source.invalid_records', { invalid: converted.invalid })
    if (converted.duplicates > 0) logger.debug('source.duplicates', { duplicates: converted.duplicates })
    if (converted.observations.length === 0 && warnings.length === 0) {
      warn('source.no_records', {})
    }
    status.status = warnings.length > 0 || converted.observations.length === 0 ? 'degraded' : 'ok'
    if (status.status === 'degraded') status.error = warningSummary(warnings) ?? 'no indicators extracted'
    return {
      status,
      observations: converted.observations,
      warnings,
      duplicates: converted.duplicates,
      invalid: converted.invalid,
    }
  } catch (error) {
    const cancelled = signal?.aborted === true
    const aborted = error?.name === 'AbortError' || error?.code === 'ABORT_ERR'
    if (cancelled && aborted) {
      status.status = 'skipped'
      status.error = 'cancelled'
    } else if (timedOut) {
      status.status = 'failed'
      status.error = `source timeout after ${options.sourceTimeout}ms`
    } else {
      status.status = 'failed'
      status.error = redactSecrets(error instanceof Error ? error.message : String(error), runtime.secrets).slice(0, 500)
    }
    status.error = redactSecrets(status.error, runtime.secrets)
    logger.error('source.failed', { error: status.error })
    return { status, observations: [], warnings, duplicates: 0, invalid: 0 }
  } finally {
    clearTimeout(timer)
    if (signal) signal.removeEventListener('abort', onGlobalAbort)
    status.finishedAt = isoNow(now)
    status.requests = stats.requests
    status.bytes = stats.bytes
  }
}

/* -------------------------------------------------------------------------- */
/* Catalog snapshot                                                           */
/* -------------------------------------------------------------------------- */

/**
 * Build one `IntelSourceInfo`-compatible catalog entry with health merged in.
 *
 * @param {object} source
 * @param {object} [status]
 * @param {object} [options] `{now}`
 * @returns {object}
 */
export function sourceCatalogEntry(source, status, options = {}) {
  const entry = {
    id: source.id,
    name: source.name,
    category: source.category,
    format: source.format,
    redistribute: source.redistribute === true,
    enabled: source.enabled !== false,
  }
  const homepage = source.homepage ?? source.url
  if (homepage) entry.homepage = homepage
  if (typeof source.url === 'string') entry.feedUrl = source.url
  if (source.language) entry.language = source.language
  if (source.license && typeof source.license.name === 'string') {
    entry.license = { name: source.license.name, url: source.license.url }
    if (source.license.url) entry.licenseUrl = source.license.url
  }
  if (source.attribution) entry.attribution = source.attribution
  if (typeof source.maxRecords === 'number') entry.maxRecords = source.maxRecords
  if (Array.isArray(source.tags) && source.tags.length > 0) entry.tags = source.tags
  if (Array.isArray(source.iocTypes) && source.iocTypes.length > 0) entry.iocTypes = source.iocTypes
  if (source.notes) entry.notes = source.notes
  const effectiveStatus =
    status?.status ?? (source.enabled === false ? 'disabled' : source.redistribute !== true ? 'skipped' : 'ok')
  entry.status = effectiveStatus
  if (status?.startedAt) entry.lastRun = status.startedAt
  if (status && (status.status === 'ok' || status.status === 'degraded') && status.finishedAt) {
    entry.lastSuccess = status.finishedAt
  }
  if (status) entry.indicators = status.records
  if (status?.error) entry.error = status.error
  if (status?.fallback) entry.fallback = status.fallback
  return entry
}

/* -------------------------------------------------------------------------- */
/* Main                                                                       */
/* -------------------------------------------------------------------------- */

/**
 * Run the crawler CLI.
 *
 * @param {string[]} argv
 * @param {object} [deps] test hooks
 * @param {string} [deps.cwd]
 * @param {NodeJS.ProcessEnv} [deps.env]
 * @param {object} [deps.stdout] writable stream
 * @param {object} [deps.stderr] writable stream
 * @param {Function} [deps.fetchImpl]
 * @param {Function} [deps.now] clock returning Date
 * @param {object[]} [deps.sources] pre-loaded catalog (skips disk load)
 * @returns {Promise<number>} exit code
 */
export async function main(argv = [], deps = {}) {
  const cwd = deps.cwd ?? process.cwd()
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const now = deps.now ?? (() => new Date())
  const writeOut = (text) => stdout.write(text)
  const writeErr = (text) => stderr.write(text)

  const { options, errors } = parseArgs(argv)
  if (options.help) {
    writeOut(USAGE)
    return 0
  }
  if (errors.length > 0) {
    for (const error of errors) writeErr(`error: ${error}\n`)
    writeErr(`\n${USAGE}`)
    return 1
  }

  const logger = createLogger({ level: options.logLevel, stream: stderr })
  const startedAt = isoNow(now)

  // Load / validate the catalog.
  let sources = deps.sources
  let catalogErrors = []
  let catalogWarnings = []
  if (!sources) {
    const loaded = await loadSources({ rootDir: path.resolve(cwd, 'sources') })
    sources = loaded.sources
    catalogErrors = loaded.errors
    catalogWarnings = loaded.warnings
    for (const warning of catalogWarnings) logger.warn('catalog.warning', { message: warning })
    if (catalogErrors.length > 0) {
      for (const error of catalogErrors) writeErr(`catalog error: ${error}\n`)
      if (options.strict) {
        writeErr(`\nstrict mode: ${catalogErrors.length} source configuration error(s)\n`)
        return 1
      }
      logger.warn('catalog.invalid_sources_ignored', { errors: catalogErrors.length })
    }
  }

  const { selected, unknownIds } = filterSources(sources, {
    ids: options.sources,
    categories: options.categories,
  })
  if (unknownIds.length > 0) {
    writeErr(`error: unknown source id(s): ${unknownIds.join(', ')}\n`)
    writeErr('run with --dry-run to list configured source ids\n')
    return 1
  }
  if (selected.length === 0) {
    writeErr('error: no sources matched the filters\n')
    return 1
  }

  // Dry run: plan only, no network and no writes.
  if (options.dryRun) {
    const rows = selected.map((source) => [
      source.id,
      source.category,
      source.format,
      source.enabled === false ? 'disabled' : 'enabled',
      source.redistribute ? 'yes' : 'no',
      source.license?.name ?? '',
      source.homepage ?? source.url,
    ])
    const header = ['ID', 'CATEGORY', 'FORMAT', 'STATE', 'REDIST', 'LICENSE', 'URL']
    const widths = columnWidths(header, rows, 54)
    writeOut(`Pig IOC crawl plan (dry run) — ${selected.length} source(s)\n\n`)
    writeOut(`${formatRow(header, widths)}\n${formatRow(header.map(() => '-'.repeat(6)), widths)}\n`)
    for (const row of rows) writeOut(`${formatRow(row, widths)}\n`)
    writeOut(`\nno network requests or output files were produced\n`)
    return 0
  }

  // Prepare output/cache directories.
  const outDir = path.resolve(cwd, options.outDir)
  const cacheDir = path.resolve(cwd, options.cacheDir)
  const cache = new HttpCache({
    dir: path.join(cacheDir, 'http'),
    logger,
    maxAgeMs: 6 * 60 * 60 * 1000,
  })
  await mkdir(outDir, { recursive: true })

  const globalController = new AbortController()
  let interrupted = false
  const onSignal = () => {
    interrupted = true
    logger.warn('crawl.interrupted', { message: 'cancelling in-flight sources' })
    globalController.abort()
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)

  const enabledSources = selected.filter((source) => source.enabled !== false)
  logger.info('crawl.start', {
    sources: selected.length,
    enabled: enabledSources.length,
    concurrency: options.concurrency,
  })

  let results
  try {
    results = await runPool(selected, options.concurrency, async (source) => {
      if (globalController.signal.aborted) {
        const timestamp = isoNow(now)
        return {
          status: {
            id: source.id,
            name: source.name,
            category: source.category,
            status: 'skipped',
            startedAt: timestamp,
            finishedAt: timestamp,
            records: 0,
            requests: 0,
            bytes: 0,
            error: 'cancelled',
          },
          observations: [],
          warnings: [],
          duplicates: 0,
          invalid: 0,
        }
      }
      return crawlSource(source, {
        cache,
        logger,
        options,
        env,
        now,
        signal: globalController.signal,
        fetchImpl: deps.fetchImpl,
      })
    })
  } finally {
    process.removeListener('SIGINT', onSignal)
    process.removeListener('SIGTERM', onSignal)
  }

  // Aggregate in catalog order (stable output).
  const observations = []
  for (const result of results) {
    for (const observation of result.observations) observations.push(observation)
  }
  let truncated = false
  if (options.maxRecords !== undefined && observations.length > options.maxRecords) {
    observations.length = options.maxRecords
    truncated = true
    logger.warn('crawl.record_cap', { cap: options.maxRecords })
  }

  const finishedAt = isoNow(now)
  const durationMs = Math.max(0, new Date(finishedAt).getTime() - new Date(startedAt).getTime())
  const sourceStatuses = results.map((result) => result.status)
  const totals = {
    records: observations.length,
    sourcesOk: sourceStatuses.filter((status) => status.status === 'ok').length,
    sourcesFailed: sourceStatuses.filter((status) => status.status === 'failed').length,
    sourcesDegraded: sourceStatuses.filter((status) => status.status === 'degraded').length,
  }
  const runSummary = {
    schema: SUMMARY_SCHEMA,
    startedAt,
    finishedAt,
    durationMs,
    sources: sourceStatuses,
    totals,
    degraded: totals.sourcesFailed > 0 || totals.sourcesDegraded > 0,
  }
  const catalogEntries = selected.map((source, index) => sourceCatalogEntry(source, sourceStatuses[index]))

  // Write the pipeline hand-off atomically.
  const rawPath = path.join(outDir, 'raw.ndjson')
  const runPath = path.join(outDir, 'run.json')
  const sourcesPath = path.join(outDir, 'sources.json')
  await writeFileAtomic(rawPath, observations.map((observation) => JSON.stringify(observation)).join('\n') + (observations.length > 0 ? '\n' : ''))
  await writeFileAtomic(runPath, `${JSON.stringify(runSummary, null, 2)}\n`)
  await writeFileAtomic(sourcesPath, `${JSON.stringify(catalogEntries, null, 2)}\n`)

  // Human summary on stdout.
  const rows = sourceStatuses.map((status, index) => [
    status.id,
    selected[index]?.format ?? '',
    status.status,
    String(status.records),
    String(status.requests),
    `${Math.round((status.bytes ?? 0) / 1024)}K`,
    status.fallback ?? '',
    truncate(status.error ?? '', 46),
  ])
  const header = ['SOURCE', 'FORMAT', 'STATUS', 'RECORDS', 'REQS', 'BYTES', 'FALLBACK', 'NOTE']
  const widths = columnWidths(header, rows, 48)
  writeOut(`\nPig IOC crawl — ${startedAt} → ${finishedAt} (${Math.round(durationMs / 1000)}s)\n`)
  writeOut(`${formatRow(header, widths)}\n${formatRow(header.map(() => '-'.repeat(6)), widths)}\n`)
  for (const row of rows) writeOut(`${formatRow(row, widths)}\n`)
  writeOut(
    `\nrecords: ${totals.records}${truncated ? ' (global cap reached)' : ''} · ` +
      `ok: ${totals.sourcesOk} · degraded: ${totals.sourcesDegraded} · failed: ${totals.sourcesFailed} · ` +
      `disabled: ${sourceStatuses.filter((status) => status.status === 'disabled').length} · ` +
      `skipped: ${sourceStatuses.filter((status) => status.status === 'skipped').length}\n`,
  )
  writeOut(`output: ${rawPath} (${totals.records} records), ${runPath}, ${sourcesPath}\n`)
  if (interrupted) writeOut('interrupted: partial output written\n')

  if (interrupted) return 130
  if (options.strict && totals.sourcesFailed > 0) {
    writeErr(`strict mode: ${totals.sourcesFailed} enabled source(s) failed\n`)
    return 1
  }
  return 0
}

/** Write a file atomically (tmp + rename). */
async function writeFileAtomic(filePath, content) {
  const tmpPath = `${filePath}.tmp-${process.pid}`
  await writeFile(tmpPath, content)
  await rename(tmpPath, filePath)
}

/** Module entry point. */
const isMain =
  typeof process !== 'undefined' &&
  Boolean(process.argv?.[1]) &&
  fileURLToPath(import.meta.url) === path.resolve(process.argv[1])

if (isMain) {
  main(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code
    })
    .catch((error) => {
      process.stderr.write(`fatal: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`)
      process.exitCode = 1
    })
}
