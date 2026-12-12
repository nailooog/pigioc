#!/usr/bin/env node
/**
 * Download, verify and cache the free DB-IP Lite City + ASN MMDB databases.
 *
 *   npm run geo:update                 # download current/previous month, verify
 *   npm run geo:update -- --check      # verify the existing cache only
 *   npm run geo:update -- --force      # re-download even when the cache is fresh
 *   npm run geo:update -- --month 2026-11
 *
 * Data: DB-IP Lite, licensed CC BY 4.0.
 * Attribution: "IP Geolocation by DB-IP (https://db-ip.com)".
 *
 * The current month's file may not be published yet; the previous month is
 * tried automatically. `GEO_DB_CITY_URL` / `GEO_DB_ASN_URL` override the URLs
 * (useful for mirrors or pre-provisioned CI caches).
 *
 * Failures degrade gracefully (existing cache is kept, exit code 0 with a
 * warning) unless `--require` is passed.
 */
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { gunzipSync } from 'node:zlib'
import { Reader } from 'maxmind'
import {
  GEO_ATTRIBUTION,
  GEO_CACHE_FILES,
  GEO_LICENSE,
  GEO_PROVIDER,
  inspectGeoCache,
  lookupIp,
  metadataFromReader,
  openReaderBuffer,
  readGeoMetadata,
} from '../lib/geo-db.mjs'
import { createLogger, ensureDir, formatBytes, parseArgs, argString, argBool, writeJsonAtomic } from '../lib/util.mjs'

const DOWNLOAD_TIMEOUT_MS = Number(process.env.GEO_DB_TIMEOUT_MS ?? 180_000)
const MAX_ATTEMPTS = Math.max(1, Number(process.env.GEO_DB_RETRIES ?? 2))
const DATABASE_URL_BASE = 'https://download.db-ip.com/free'

/** Inventory of the two databases we manage. */
const DATABASES = [
  {
    kind: 'city',
    env: 'GEO_DB_CITY_URL',
    file: GEO_CACHE_FILES.city,
    urlFor: (month) => `${DATABASE_URL_BASE}/dbip-city-lite-${month}.mmdb.gz`,
    expectedType: /city/i,
    sampleIp: '8.8.8.8',
    sampleCheck: (result) => Boolean(result.geo?.countryCode),
  },
  {
    kind: 'asn',
    env: 'GEO_DB_ASN_URL',
    file: GEO_CACHE_FILES.asn,
    urlFor: (month) => `${DATABASE_URL_BASE}/dbip-asn-lite-${month}.mmdb.gz`,
    expectedType: /asn/i,
    sampleIp: '8.8.8.8',
    sampleCheck: (result) => Boolean(result.asn?.asn),
  },
]

/** Format a Date as the DB-IP YYYY-MM release month (UTC). */
export function monthString(date = new Date()) {
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, '0')}`
}

/** Previous UTC month. */
export function previousMonthString(date = new Date()) {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() - 1, 1))
  return monthString(d)
}

/**
 * Candidate release months, newest first. The current month frequently is not
 * published yet, hence the previous month fallback.
 * @param {Date} [now]
 * @returns {string[]}
 */
export function candidateMonths(now = new Date()) {
  const months = [monthString(now), previousMonthString(now)]
  return [...new Set(months)]
}

/**
 * Candidate download URLs for one database, in priority order.
 * @param {'city'|'asn'} kind
 * @param {{now?: Date, month?: string|null, env?: Record<string, string|undefined>}} [options]
 * @returns {Array<{month: string, url: string, overridden: boolean}>}
 */
export function candidateDatabaseUrls(kind, options = {}) {
  const entry = DATABASES.find((db) => db.kind === kind)
  if (!entry) throw new Error(`Unknown geo database kind: ${kind}`)
  const env = options.env ?? process.env
  const override = env[entry.env]
  if (override) return [{ month: options.month ?? 'override', url: override, overridden: true }]
  const months = options.month ? [options.month] : candidateMonths(options.now ?? new Date())
  return months.map((month) => ({ month, url: entry.urlFor(month), overridden: false }))
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex')
}

/** Download a URL into a Buffer with retries; returns null on 404. */
async function download(url, log) {
  let lastError = null
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    try {
      log.info(`  GET ${url} (attempt ${attempt}/${MAX_ATTEMPTS})`)
      const response = await fetch(url, {
        redirect: 'follow',
        signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
        headers: { 'user-agent': 'pigioc-geo-update/0.1 (+https://github.com/nailooog/pigioc)' },
      })
      if (response.status === 404) return { notFound: true }
      if (!response.ok) throw new Error(`HTTP ${response.status} ${response.statusText}`)
      const buffer = Buffer.from(await response.arrayBuffer())
      if (buffer.length === 0) throw new Error('empty response body')
      return { buffer, url: response.url || url }
    } catch (error) {
      lastError = error
      log.warn(`  download failed: ${error.message}`)
      if (attempt < MAX_ATTEMPTS) await new Promise((resolve) => setTimeout(resolve, 1500 * attempt))
    }
  }
  return { error: lastError ?? new Error('download failed') }
}

/** Decompress a gzip buffer when it looks gzipped. */
export function maybeGunzip(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new TypeError('expected a Buffer')
  const gzipped = buffer.length > 2 && buffer[0] === 0x1f && buffer[1] === 0x8b
  if (!gzipped) return { data: buffer, gzipped: false }
  return { data: gunzipSync(buffer), gzipped: true }
}

/**
 * Verify a downloaded MMDB database and return its metadata.
 * Throws when the file is not a valid database of the expected kind.
 * @param {Buffer} mmdb
 * @param {{kind: 'city'|'asn', expectedType: RegExp, sampleIp: string, sampleCheck: (r: object) => boolean}} entry
 * @param {string} scratchDir
 */
export function verifyDatabase(mmdb, entry, scratchDir) {
  if (mmdb.length < 1024) throw new Error('database file is suspiciously small')
  let reader
  try {
    reader = openReaderBuffer(mmdb)
  } catch (error) {
    throw new Error(`not a readable MMDB database: ${error.message}`)
  }
  const metadata = metadataFromReader(reader.metadata)
  if (!metadata.databaseType || !entry.expectedType.test(metadata.databaseType)) {
    throw new Error(`unexpected databaseType "${metadata.databaseType}" for ${entry.kind} database`)
  }
  if (metadata.ipVersion !== 6) throw new Error(`expected IPv6 MMDB, got ipVersion=${metadata.ipVersion}`)
  const sample = lookupIp(entry.sampleIp, {
    city: entry.kind === 'city' ? reader : null,
    asn: entry.kind === 'asn' ? reader : null,
  })
  if (!entry.sampleCheck(sample)) {
    throw new Error(`sample lookup for ${entry.sampleIp} returned no data`)
  }
  return metadata
}

/**
 * Download and cache one database. Returns the metadata block or null.
 */
async function updateDatabase(entry, options) {
  const { log, cacheDir, force, checkOnly } = options
  const targetFile = path.join(cacheDir, entry.file)
  const existing = fs.existsSync(targetFile)
  if (checkOnly) {
    if (!existing) {
      log.warn(`missing ${entry.file} — run npm run geo:update`)
      return null
    }
    try {
      const buffer = fs.readFileSync(targetFile)
      const metadata = verifyDatabase(buffer, entry, cacheDir)
      log.info(`  ${entry.file}: ok (${formatBytes(buffer.length)}, ${metadata.databaseType})`)
      return { file: entry.file, bytes: buffer.length, sha256: sha256(buffer), ...metadata }
    } catch (error) {
      log.error(`  ${entry.file}: invalid — ${error.message}`)
      return { error: error.message }
    }
  }

  const candidates = candidateDatabaseUrls(entry.kind, {
    month: options.month,
    env: process.env,
  })
  for (const candidate of candidates) {
    const result = await download(candidate.url, log)
    if (result.notFound) {
      log.warn(`  ${candidate.month} release not published yet (404)`)
      continue
    }
    if (result.error) {
      log.warn(`  ${candidate.month} download failed: ${result.error.message}`)
      continue
    }
    try {
      const { data, gzipped } = maybeGunzip(result.buffer)
      if (!gzipped) log.warn('  response was not gzip-compressed; treating as raw MMDB')
      const metadata = verifyDatabase(data, entry, cacheDir)
      await ensureDir(cacheDir)
      const tmp = `${targetFile}.tmp-${process.pid}`
      fs.writeFileSync(tmp, data)
      fs.renameSync(tmp, targetFile)
      log.info(
        `  ${entry.file}: ${formatBytes(data.length)} (${metadata.databaseType}, build ${metadata.buildEpoch}) from ${candidate.url}`,
      )
      return {
        file: entry.file,
        url: candidate.url,
        month: candidate.month,
        downloadedAt: new Date().toISOString(),
        bytes: data.length,
        downloadBytes: result.buffer.length,
        sha256: sha256(data),
        downloadSha256: sha256(result.buffer),
        ...metadata,
        buildEpochIso: Number.isFinite(metadata.buildEpoch)
          ? new Date(metadata.buildEpoch * 1000).toISOString()
          : undefined,
      }
    } catch (error) {
      log.warn(`  ${candidate.month} verification failed: ${error.message}`)
      // fall through to the next candidate (usually the previous month)
    }
  }

  if (existing && !force) {
    log.warn(`  keeping existing cached ${entry.file} (download unavailable)`)
    try {
      const buffer = fs.readFileSync(targetFile)
      const metadata = verifyDatabase(buffer, entry, cacheDir)
      return { file: entry.file, bytes: buffer.length, sha256: sha256(buffer), ...metadata }
    } catch {
      return { error: 'existing cache is invalid' }
    }
  }
  return null
}

async function main(argv) {
  const args = parseArgs(argv, {
    values: ['cache', 'month', 'log-level'],
    booleans: ['check', 'force', 'require', 'help'],
    aliases: { h: 'help', v: 'log-level' },
  })
  if (argBool(args, 'help')) {
    console.log('Usage: npm run geo:update -- [--cache .geo-cache] [--check] [--force] [--month YYYY-MM] [--require]')
    return 0
  }
  const log = createLogger(argString(args, 'log-level', 'info'))
  const cacheDir = path.resolve(argString(args, 'cache', '.geo-cache'))
  const checkOnly = argBool(args, 'check')
  const force = argBool(args, 'force')
  const requireGeo = argBool(args, 'require')
  const month = argString(args, 'month', null)

  await ensureDir(cacheDir)
  const existingMetadata = readGeoMetadata(cacheDir) ?? null
  log.info(`Geo cache: ${cacheDir}`)
  log.info(`DB-IP Lite (CC BY 4.0) — ${GEO_ATTRIBUTION}`)

  /** @type {Record<string, object|undefined>} */
  const databases = { ...(existingMetadata?.databases ?? {}) }
  let failures = 0
  for (const entry of DATABASES) {
    const result = await updateDatabase(entry, { log, cacheDir, force, checkOnly, month })
    if (!result) {
      failures += 1
      continue
    }
    if (result.error) {
      failures += 1
      continue
    }
    databases[entry.kind] = result
  }

  if (checkOnly) {
    if (failures > 0) {
      log.error(`Geo cache check failed (${failures} database(s) unusable)`)
      return 1
    }
    log.info('Geo cache OK')
    return 0
  }

  if (failures > 0 && failures === DATABASES.length && !databases.city && !databases.asn) {
    const message = `No geo database available at ${cacheDir}; IP indicators will have no geo/ASN data`
    if (requireGeo) {
      log.error(message)
      return 1
    }
    log.warn(message)
    return 0
  }

  const metadata = {
    schema: 1,
    provider: GEO_PROVIDER,
    product: 'DB-IP Lite (City + ASN)',
    attribution: GEO_ATTRIBUTION,
    license: { name: GEO_LICENSE.name, url: GEO_LICENSE.url },
    updatedAt: new Date().toISOString(),
    source: 'https://db-ip.com',
    databases,
  }
  await writeJsonAtomic(path.join(cacheDir, GEO_CACHE_FILES.metadata), metadata, 2)
  log.info(`Wrote ${path.join(cacheDir, GEO_CACHE_FILES.metadata)}`)

  const inspection = inspectGeoCache(cacheDir)
  if (!inspection.available) {
    const message = 'Geo city database still unavailable after update'
    if (requireGeo) {
      log.error(message)
      return 1
    }
    log.warn(message)
  }
  return 0
}

const isEntryPoint = (() => {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)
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
      console.error(`[error] geo:update failed: ${error.stack ?? error}`)
      process.exitCode = 1
    })
}

export { main }
