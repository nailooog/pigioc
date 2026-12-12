#!/usr/bin/env node
/**
 * Tiny zero-dependency local HTTP service over the static dataset.
 *
 *   npm run serve                 # http://127.0.0.1:8787
 *   npm run serve -- --port 9000 --dir .geo-cache/live-build
 *
 * Exposes:
 *   /api/v1/*                     the static files under public/data/v1
 *   /api/v1/exports/*             release exports (when .export-output exists)
 *   /api/v1/query?value=…&type=…  server-side bucket lookup (exact match)
 *   /health                       liveness + dataset build info
 *
 * CORS is enabled so the UI (or a notebook) can call it directly.
 * The production/canonical deployment stays fully static; `/query` only exists
 * in this local convenience server.
 */
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { bucketOf } from './lib/bucket.mjs'
import { detectType, normalizeValue } from './lib/canonical.mjs'
import { compareStrings, createLogger, parseArgs, argNumber, argString, argBool } from './lib/util.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..')

const MIME_TYPES = {
  '.json': 'application/json; charset=utf-8',
  '.yaml': 'text/yaml; charset=utf-8',
  '.yml': 'text/yaml; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.gz': 'application/gzip',
  '.txt': 'text/plain; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
}

const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET,HEAD,OPTIONS',
  'access-control-allow-headers': '*',
  'access-control-max-age': '86400',
}

/**
 * Create the local service.
 * @param {{
 *   dir: string,
 *   exportsDir?: string,
 *   port?: number,
 *   host?: string,
 *   log?: object,
 * }} options
 */
export function createServer(options) {
  const dataDir = path.resolve(options.dir)
  const exportsDir = options.exportsDir ? path.resolve(options.exportsDir) : null
  const log = options.log ?? createLogger('info')
  let metaCache = null

  function loadMeta() {
    if (metaCache) return metaCache
    try {
      metaCache = JSON.parse(fs.readFileSync(path.join(dataDir, 'meta.json'), 'utf8'))
    } catch (error) {
      log.warn(`cannot read ${path.join(dataDir, 'meta.json')}: ${error.message}`)
      metaCache = null
    }
    return metaCache
  }

  function sendJson(response, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload)
    response.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      ...CORS_HEADERS,
      ...extraHeaders,
    })
    response.end(body)
  }

  /** Serve one file safely (no path traversal) with ETag/304 support. */
  function serveFile(request, response, rootDir, relativePath) {
    if (!rootDir) return sendJson(response, 404, { error: 'not_found' })
    let decoded
    try {
      decoded = decodeURIComponent(relativePath)
    } catch {
      // Malformed percent-encoding (e.g. `%`, `%ZZ`): reject the request instead
      // of letting a URIError crash the whole server process.
      return sendJson(response, 400, { error: 'invalid_path' })
    }
    const file = path.resolve(rootDir, '.' + path.posix.sep + decoded)
    if (file !== rootDir && !file.startsWith(rootDir + path.sep)) {
      return sendJson(response, 400, { error: 'invalid_path' })
    }
    let stat
    try {
      stat = fs.statSync(file)
      if (!stat.isFile()) throw new Error('not a file')
    } catch {
      return sendJson(response, 404, { error: 'not_found', path: decoded })
    }
    const etag = `"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`
    const headers = {
      'content-type': MIME_TYPES[path.extname(file).toLowerCase()] ?? 'application/octet-stream',
      'content-length': stat.size,
      etag,
      'cache-control': 'public, max-age=60',
      ...CORS_HEADERS,
    }
    if (request.headers['if-none-match'] === etag) {
      response.writeHead(304, { etag, ...CORS_HEADERS })
      return response.end()
    }
    response.writeHead(200, headers)
    if (request.method === 'HEAD') return response.end()
    fs.createReadStream(file)
      .on('error', (error) => {
        log.error(`stream error for ${decoded}: ${error.message}`)
        response.destroy()
      })
      .pipe(response)
  }

  /** Exact-match lookup implemented server-side. */
  function handleQuery(request, response, url) {
    const rawValue = url.searchParams.get('value') ?? ''
    const rawType = url.searchParams.get('type') ?? ''
    if (!rawValue.trim()) {
      return sendJson(response, 400, { found: false, error: 'missing_value', hint: 'pass ?value=<indicator>&type=<iocType>' })
    }
    let type = rawType.trim() || null
    let value = null
    if (type) {
      const normalized = normalizeValue(type, rawValue)
      if (!normalized.ok) {
        return sendJson(response, 400, { found: false, error: 'invalid_value', reason: normalized.reason, type })
      }
      type = normalized.type
      value = normalized.value
    } else {
      const detected = detectType(rawValue)
      if (!detected.type) {
        return sendJson(response, 400, { found: false, error: 'unrecognized_value', reason: detected.reason })
      }
      type = detected.type
      value = detected.value
    }
    const meta = loadMeta()
    if (!meta) {
      return sendJson(response, 503, { found: false, error: 'dataset_unavailable', hint: 'run npm run data:build first' })
    }
    const bucketCount = meta.buckets?.[type]
    if (!bucketCount) return sendJson(response, 404, { found: false, error: 'type_not_published', type, value })
    const bucket = bucketOf(type, value, bucketCount)
    const shardPath = path.join(dataDir, 'lookup', type, `${bucket}.json`)
    let shard
    try {
      shard = JSON.parse(fs.readFileSync(shardPath, 'utf8'))
    } catch {
      return sendJson(response, 404, {
        found: false,
        query: { value, type, bucket },
        hint: 'lookup shard missing => indicator not in this dataset build',
      })
    }
    const indicator = shard.items?.[value]
    if (!indicator) {
      return sendJson(response, 404, { found: false, query: { value, type, bucket } })
    }
    return sendJson(response, 200, {
      found: true,
      query: { value, type, bucket, bucketCount },
      buildId: meta.buildId,
      indicator,
    })
  }

  /** Route one request; any unexpected throw is contained by the caller. */
  function route(request, response) {
    if (request.method === 'OPTIONS') {
      response.writeHead(204, CORS_HEADERS)
      return response.end()
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return sendJson(response, 405, { error: 'method_not_allowed' })
    }
    const url = new URL(request.url ?? '/', `http://${request.headers.host ?? 'localhost'}`)
    const pathname = url.pathname

    if (pathname === '/health') {
      const meta = loadMeta()
      return sendJson(response, 200, {
        status: meta ? 'ok' : 'degraded',
        service: 'pigioc-local',
        dataDir,
        buildId: meta?.buildId ?? null,
        generatedAt: meta?.generatedAt ?? null,
        indicators: meta?.counts?.indicators ?? 0,
        uptimeSeconds: Math.round(process.uptime()),
      })
    }
    if (pathname === '/' || pathname === '/api/v1' || pathname === '/api/v1/') {
      const meta = loadMeta()
      return sendJson(response, 200, {
        service: 'Pig IOC local data service',
        buildId: meta?.buildId ?? null,
        dataDir,
        endpoints: {
          meta: '/api/v1/meta.json',
          lookup: '/api/v1/lookup/<type>/<bucket>.json',
          feeds: '/api/v1/feeds/<type>/index.json',
          geo: '/api/v1/geo/countries.json',
          sources: '/api/v1/sources.json',
          schema: '/api/v1/schema.json',
          openapi: '/api/v1/openapi.yaml',
          checksums: '/api/v1/checksums.json',
          query: '/api/v1/query?value=1.2.3.4&type=ipv4',
          exports: exportsDir ? '/api/v1/exports/manifest.json' : null,
          health: '/health',
        },
      })
    }
    if (pathname === '/api/v1/query') return handleQuery(request, response, url)
    if (pathname.startsWith('/api/v1/exports/')) {
      return serveFile(request, response, exportsDir, pathname.slice('/api/v1/exports/'.length))
    }
    if (pathname.startsWith('/api/v1/')) {
      return serveFile(request, response, dataDir, pathname.slice('/api/v1/'.length))
    }
    return sendJson(response, 404, { error: 'not_found', hint: 'API paths start with /api/v1/' })
  }

  const server = http.createServer((request, response) => {
    // Defensive wrapper: a malformed path must never take the process down,
    // not even when a future route forgets its own try/catch.
    try {
      route(request, response)
    } catch (error) {
      log.error(`request failed (${request.url ?? '?'}): ${error.message}`)
      if (!response.headersSent) {
        sendJson(response, 500, { error: 'internal_error' })
      } else {
        response.destroy()
      }
    }
  })

  return { server, dataDir, exportsDir }
}

export async function main(argv) {
  const args = parseArgs(argv, {
    values: ['port', 'host', 'dir', 'exports', 'log-level'],
    booleans: ['help'],
    aliases: { h: 'help', p: 'port', v: 'log-level' },
  })
  if (argBool(args, 'help')) {
    console.log(`Usage: npm run serve -- [options]

  --port <n>           port (default 8787)
  --host <addr>        bind address (default 127.0.0.1)
  --dir <dir>          static dataset directory (default public/data/v1)
  --exports <dir>      release exports directory (default .export-output)
  --log-level <level>  debug|info|warn|error|silent (default info)`)
    return 0
  }
  const log = createLogger(argString(args, 'log-level', 'info'))
  const port = argNumber(args, 'port', Number(process.env.PORT ?? 8787))
  const host = argString(args, 'host', '127.0.0.1')
  const dir = argString(args, 'dir', path.join(REPO_ROOT, 'public', 'data', 'v1'))
  const exportsDir = argString(args, 'exports', path.join(REPO_ROOT, '.export-output'))
  const exportsAvailable = (() => {
    try {
      return fs.existsSync(path.join(exportsDir, 'manifest.json'))
    } catch {
      return false
    }
  })()

  const { server } = createServer({
    dir,
    exportsDir: exportsAvailable ? exportsDir : null,
    log,
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, resolve)
  })
  const base = `http://${host}:${port}/api/v1`
  log.info(`Pig IOC local data service listening on http://${host}:${port}`)
  log.info(`  dataset: ${path.resolve(dir)}${exportsAvailable ? ` (exports: ${path.resolve(exportsDir)})` : ''}`)
  log.info('')
  log.info('Example requests:')
  log.info(`  curl ${base}/meta.json`)
  log.info(`  curl ${base}/lookup/ipv4/0.json`)
  log.info(`  curl ${base}/feeds/domain/index.json`)
  log.info(`  curl "${base}/query?value=1.2.3.4&type=ipv4"`)
  log.info(`  curl "${base}/query?value=hxxps://bad[.]example/x"`)
  log.info(`  curl http://${host}:${port}/health`)
  log.info('')
  log.info('Press Ctrl+C to stop.')

  const shutdown = () => {
    log.info('Shutting down…')
    server.close(() => process.exit(0))
    setTimeout(() => process.exit(0), 2000).unref()
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
  return new Promise(() => {})
}

const isEntryPoint = (() => {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isEntryPoint) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(`[error] serve failed: ${error.message}`)
    process.exitCode = 1
  })
}
