/**
 * Resilient HTTP client for the Pig IOC crawler.
 *
 * Features
 *  - per-attempt timeouts and external AbortSignal cancellation,
 *  - retries with exponential backoff + jitter, honouring `Retry-After`,
 *  - per-host rate limiting (minimum interval + max concurrency),
 *  - manual redirect handling with a hard redirect limit,
 *  - streaming reads with a hard maximum response size,
 *  - conditional GET disk cache (`ETag` / `Last-Modified`) through
 *    {@link HttpCache}, including a stale-cache fallback when the origin is
 *    unreachable (reported to the caller via `cached: 'stale'`),
 *  - transparent decompression of raw gzip payloads (some Chinese government
 *    sites return gzip bytes without `Content-Encoding`) and charset
 *    detection/decoding (UTF-8, GBK/GB18030, Big5, UTF-16, …),
 *  - structured JSON-lines logging on stderr.
 *
 * The module exports both the high-level {@link createHttpClient} helper and
 * the building blocks so the behaviour can be unit tested with mocked fetch.
 */

import { setDefaultResultOrder } from 'node:dns'
import { isIP, setDefaultAutoSelectFamily } from 'node:net'
import { gunzipSync } from 'node:zlib'
import { HttpCache } from './cache.mjs'

// Prefer IPv4 for outbound requests. Several CI/egress environments have
// broken or filtered IPv6 connectivity, which makes dual-stack origins (CISA,
// some vendors) fail with ETIMEDOUT on the IPv6 address even though IPv4
// works. This is a no-op on IPv4-only hosts and can be disabled with
// PIGIOC_DNS_IPV4_FIRST=0.
if (process.env.PIGIOC_DNS_IPV4_FIRST !== '0') {
  try {
    setDefaultResultOrder('ipv4first')
    // Happy-eyeballs (autoSelectFamily) aborts the whole connection when one
    // address family fails with ETIMEDOUT — which happens on networks whose
    // IPv6 path is black-holed. Disable it so the IPv4-first DNS order wins.
    setDefaultAutoSelectFamily(false)
  } catch {
    /* older Node versions: keep the platform default */
  }
}

/** Crawler identity sent with every request (required by some origins). */
export const USER_AGENT = 'PigIOC-Crawler/1.0 (+https://github.com/nailooog/pigioc)'

/** Private, reserved and metadata IPv4 ranges that redirects must never reach. */
const PRIVATE_IPV4_RANGES = [
  [0, 8], // 0.0.0.0/8
  [10, 8], // 10.0.0.0/8
  [100, 10], // 100.64.0.0/10 (CGNAT)
  [127, 8], // loopback
  [169, 16], // link-local / cloud metadata
  [172, 12], // 172.16.0.0/12
  [192, 24], // 192.0.0.0/24
  [192, 0, 2 * 256, 24], // 192.0.2.0/24 documentation (octets handled below)
  [192, 168, 0, 16],
  [198, 18, 0, 15],
  [198, 51, 100, 24],
  [203, 0, 113, 24],
  [224, 4], // multicast
  [240, 4], // reserved
]

function isPrivateIpv4(host) {
  const parts = host.split('.').map((part) => Number(part))
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false
  const octets = parts
  const inRange = (a, aBits, b, bBits, c, cBits, d, dBits) => {
    const mask = (bits) => (bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0)
    const address = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0
    const prefix = ((a << 24) | ((b ?? 0) << 16) | ((c ?? 0) << 8) | (d ?? 0)) >>> 0
    const bits = aBits + (bBits ?? 0) + (cBits ?? 0) + (dBits ?? 0)
    return ((address & mask(bits)) >>> 0) === ((prefix & mask(bits)) >>> 0)
  }
  return (
    inRange(0, 8) ||
    inRange(10, 8) ||
    inRange(100, 8, 64, 2) ||
    inRange(127, 8) ||
    inRange(169, 8, 254, 8) ||
    inRange(172, 8, 16, 4) ||
    inRange(192, 8, 0, 8) ||
    inRange(192, 8, 0, 8, 2, 8) ||
    inRange(192, 8, 168, 8) ||
    inRange(198, 8, 18, 7) ||
    inRange(198, 8, 51, 8, 100, 8) ||
    inRange(203, 8, 0, 8, 113, 8) ||
    inRange(224, 4) ||
    inRange(240, 4)
  )
}

function isPrivateIpv6(host) {
  const value = host.toLowerCase()
  if (value === '::' || value === '::1') return true
  if (value.startsWith('::ffff:')) return true // IPv4-mapped: conservative
  if (/^f[cd]/.test(value)) return true // ULA fc00::/7
  if (/^fe[89ab]/.test(value)) return true // link-local
  if (/^ff/.test(value)) return true // multicast
  if (value.startsWith('2001:db8')) return true // documentation
  return false
}

/**
 * Whether a redirect target is safe to follow: http(s), not a local/private/
 * reserved/metadata literal and not an internal-only hostname. Crawled feeds
 * are untrusted input, so redirects must never be used to reach internal
 * infrastructure. DNS names are additionally protected by the CI egress policy;
 * resolving a public hostname to a private address (DNS rebinding) is out of
 * scope for this fetch-layer guard.
 */
export function isSafeRedirectTarget(value, base) {
  let url
  try {
    url = new URL(value, base)
  } catch {
    return false
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false
  if (url.username !== '' || url.password !== '') return false
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (host === '') return false
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return false
  const version = isIP(host)
  if (version === 4) return !isPrivateIpv4(host)
  if (version === 6) return !isPrivateIpv6(host)
  return true
}


export const DEFAULT_TIMEOUT_MS = 30_000
export const DEFAULT_RETRIES = 2
export const DEFAULT_MAX_BYTES = 64 * 1024 * 1024
export const DEFAULT_MAX_REDIRECTS = 5

/* -------------------------------------------------------------------------- */
/* Structured logging                                                         */
/* -------------------------------------------------------------------------- */

const LOG_LEVELS = { silent: -1, error: 0, warn: 1, info: 2, debug: 3 }

/**
 * Create a JSON-lines logger writing to stderr. Every call emits one object
 * per line, which makes crawler output easy to grep in CI.
 *
 * Usage: `logger.info('http.fetch', { url, status })` or
 * `logger.warn({ event: 'cache.error', error })`.
 *
 * @param {object} [options]
 * @param {'silent'|'error'|'warn'|'info'|'debug'} [options.level]
 * @param {NodeJS.WritableStream} [options.stream]
 * @param {string} [options.source] source id included in every line
 * @returns {{level: string, enabled: (level: string) => boolean, log: Function,
 *   debug: Function, info: Function, warn: Function, error: Function, child: Function}}
 */
export function createLogger(options = {}) {
  const level = options.level ?? 'info'
  const threshold = LOG_LEVELS[level] ?? LOG_LEVELS.info
  const stream = options.stream ?? process.stderr
  const base = options.source ? { source: options.source } : {}

  const emit = (severity, eventOrFields, fields) => {
    if (LOG_LEVELS[severity] > threshold || threshold < 0) return
    let payload
    if (typeof eventOrFields === 'string') {
      payload = { event: eventOrFields, ...fields }
    } else {
      payload = { ...eventOrFields }
    }
    const line = JSON.stringify({ ts: new Date().toISOString(), level: severity, ...base, ...payload })
    try {
      stream.write(`${line}\n`)
    } catch {
      /* logging must never break a crawl */
    }
  }

  return {
    level,
    enabled: (wanted) => (LOG_LEVELS[wanted] ?? 0) <= threshold && threshold >= 0,
    log: (severity, event, fields) => emit(severity, event, fields),
    debug: (event, fields) => emit('debug', event, fields),
    info: (event, fields) => emit('info', event, fields),
    warn: (event, fields) => emit('warn', event, fields),
    error: (event, fields) => emit('error', event, fields),
    child: (extra) => createLogger({ ...options, source: extra?.source ?? options.source }),
  }
}

/* -------------------------------------------------------------------------- */
/* Rate limiting                                                              */
/* -------------------------------------------------------------------------- */

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * Per-host request scheduler: at most `maxConcurrent` in-flight requests and a
 * minimum delay between request starts.
 */
export class HostLimiter {
  /**
   * @param {object} [options]
   * @param {number} [options.minIntervalMs] delay floor between request starts
   * @param {number} [options.maxConcurrent] in-flight request cap
   */
  constructor(options = {}) {
    this.minIntervalMs = Math.max(0, Number(options.minIntervalMs) || 0)
    this.maxConcurrent = Math.max(1, Number(options.maxConcurrent) || 1)
    this.active = 0
    this.lastStart = 0
    this.queue = []
  }

  async _acquire() {
    if (this.active >= this.maxConcurrent || this.queue.length > 0) {
      await new Promise((resolve) => this.queue.push(resolve))
    }
    this.active += 1
    const wait = this.lastStart + this.minIntervalMs - Date.now()
    if (wait > 0) await sleep(wait)
    this.lastStart = Date.now()
  }

  _release() {
    this.active = Math.max(0, this.active - 1)
    const next = this.queue.shift()
    if (next) next()
  }

  /** Run `fn` respecting this limiter. */
  async run(fn) {
    await this._acquire()
    try {
      return await fn()
    } finally {
      this._release()
    }
  }
}

/** Parse a `Retry-After` header (seconds or HTTP date) into milliseconds. */
export function parseRetryAfter(value) {
  if (!value) return undefined
  const seconds = Number(value)
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000)
  const timestamp = Date.parse(value)
  if (Number.isFinite(timestamp)) return Math.max(0, timestamp - Date.now())
  return undefined
}

/** Exponential backoff with ±25% jitter, capped. */
export function computeBackoff(attempt, baseMs = 500, capMs = 30_000) {
  const raw = Math.min(capMs, baseMs * 2 ** Math.max(0, attempt))
  const jitter = raw * 0.25 * (Math.random() * 2 - 1)
  return Math.max(0, Math.round(raw + jitter))
}

/* -------------------------------------------------------------------------- */
/* Content decoding                                                           */
/* -------------------------------------------------------------------------- */

const CHARSET_ALIASES = new Map([
  ['utf8', 'utf-8'],
  ['utf-8', 'utf-8'],
  ['unicode-1-1-utf-8', 'utf-8'],
  ['gb2312', 'gbk'],
  ['gb_2312', 'gbk'],
  ['gb_2312-80', 'gbk'],
  ['gb18030', 'gb18030'],
  ['gbk', 'gbk'],
  ['big5', 'big5'],
  ['big-5', 'big5'],
  ['iso-8859-1', 'windows-1252'],
  ['latin1', 'windows-1252'],
  ['us-ascii', 'utf-8'],
  ['ascii', 'utf-8'],
  ['shift_jis', 'shift_jis'],
  ['sjis', 'shift_jis'],
  ['euc-jp', 'euc-jp'],
  ['iso-2022-jp', 'iso-2022-jp'],
  ['euc-kr', 'euc-kr'],
  ['windows-1251', 'windows-1251'],
  ['windows-1252', 'windows-1252'],
  ['utf-16le', 'utf-16le'],
  ['utf-16be', 'utf-16be'],
])

/** Normalise a charset label to something `TextDecoder` accepts. */
export function normalizeCharset(label) {
  if (!label) return null
  const cleaned = String(label).trim().toLowerCase().replace(/^["']|["']$/g, '')
  return CHARSET_ALIASES.get(cleaned) ?? cleaned
}

/** Sniff a charset from a `Content-Type` header value. */
export function charsetFromContentType(contentType) {
  if (!contentType) return null
  const match = /charset\s*=\s*("[^"]+"|'[^']+'|[^;\s]+)/i.exec(contentType)
  return match ? normalizeCharset(match[1]) : null
}

/** Sniff a charset from a BOM, when present. */
export function charsetFromBom(buffer) {
  if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) return 'utf-8'
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) return 'utf-16le'
  if (buffer.length >= 2 && buffer[0] === 0xfe && buffer[1] === 0xff) return 'utf-16be'
  return null
}

/** Sniff `<meta charset>` / `http-equiv` declarations from HTML bytes. */
export function charsetFromHtmlMeta(buffer) {
  const head = buffer.subarray(0, 4096).toString('latin1')
  const direct = /<meta[^>]+charset\s*=\s*["']?\s*([a-z0-9_-]+)/i.exec(head)
  if (direct) return normalizeCharset(direct[1])
  const httpEquiv = /<meta[^>]+content\s*=\s*["'][^"']*charset\s*=\s*([a-z0-9_-]+)/i.exec(head)
  return httpEquiv ? normalizeCharset(httpEquiv[1]) : null
}

/**
 * Decode a response body to text.
 *
 * @param {Buffer} buffer
 * @param {object} [options]
 * @param {string} [options.contentType] `Content-Type` header
 * @param {string} [options.encoding] explicit charset override from the source config
 * @returns {{ text: string, encoding: string, decompressed: boolean }}
 */
export function decodeBody(buffer, options = {}) {
  let bytes = buffer
  let decompressed = false
  // Some origins (notably several Chinese government sites) serve gzip bytes
  // without the `Content-Encoding` header; undici therefore hands them to us
  // still compressed. Detect the magic and inflate ourselves.
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    try {
      bytes = gunzipSync(bytes)
      decompressed = true
    } catch {
      /* not actually gzip: keep raw bytes */
    }
  }
  const candidates = [
    options.encoding,
    charsetFromBom(bytes),
    charsetFromContentType(options.contentType),
    charsetFromHtmlMeta(bytes),
    'utf-8',
  ].filter(Boolean)
  let lastError
  for (const candidate of candidates) {
    const label = normalizeCharset(candidate)
    if (!label) continue
    try {
      const decoder = new TextDecoder(label, { fatal: false })
      const text = decoder.decode(bytes)
      return { text, encoding: label, decompressed }
    } catch (error) {
      lastError = error
    }
  }
  // Last resort: UTF-8 with replacement characters.
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  return { text, encoding: 'utf-8', decompressed, error: lastError ? String(lastError) : undefined }
}

/* -------------------------------------------------------------------------- */
/* Errors                                                                     */
/* -------------------------------------------------------------------------- */

/** HTTP error with status/url attached. */
export class HttpError extends Error {
  constructor(message, options = {}) {
    super(message)
    this.name = 'HttpError'
    this.status = options.status
    this.url = options.url
    this.retryable = options.retryable ?? false
  }
}

/** Raised when a response exceeds the configured byte cap. */
export class MaxBytesError extends HttpError {
  constructor(message, options = {}) {
    super(message, options)
    this.name = 'MaxBytesError'
  }
}

/* -------------------------------------------------------------------------- */
/* HTTP client                                                                */
/* -------------------------------------------------------------------------- */

/**
 * Create an HTTP client bound to a cache and logger.
 *
 * @param {object} [options]
 * @param {HttpCache} [options.cache]
 * @param {object} [options.logger]
 * @param {Record<string,string>} [options.headers] headers added to every request
 * @param {number} [options.timeoutMs]
 * @param {number} [options.retries]
 * @param {number} [options.maxBytes]
 * @param {number} [options.maxRedirects]
 * @param {number} [options.rateLimitMs] per-host minimum interval
 * @param {number} [options.maxConcurrentPerHost]
 * @param {boolean} [options.useCache]
 * @param {boolean} [options.allowStaleCache]
 * @param {Function} [options.fetchImpl] injectable fetch (tests)
 * @param {{requests: number, bytes: number}} [options.stats]
 */
export function createHttpClient(options = {}) {
  const cache = options.cache ?? new HttpCache({ logger: options.logger })
  const logger = options.logger ?? createLogger({ level: 'silent' })
  const fetchImpl = options.fetchImpl ?? globalThis.fetch
  const defaults = {
    headers: { 'user-agent': USER_AGENT, accept: '*/*', ...(options.headers ?? {}) },
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    retries: options.retries ?? DEFAULT_RETRIES,
    maxBytes: options.maxBytes ?? DEFAULT_MAX_BYTES,
    maxRedirects: options.maxRedirects ?? DEFAULT_MAX_REDIRECTS,
    rateLimitMs: options.rateLimitMs ?? 1000,
    maxConcurrentPerHost: options.maxConcurrentPerHost ?? 2,
    useCache: options.useCache ?? true,
    allowStaleCache: options.allowStaleCache ?? true,
  }
  const stats = options.stats ?? { requests: 0, bytes: 0 }
  const backoffBaseMs = options.backoffBaseMs ?? 500
  const sleepImpl = options.sleepFn ?? sleep
  const limiters = new Map()
  // Secrets (resolved from the environment) must never reach logs, error
  // messages, run metadata or cache metadata. Callers that inject credentials
  // into a URL pass the concrete values here; `cacheIdentity` maps such URLs to
  // a redacted identity used as the cache key.
  const secrets = (options.secrets ?? []).filter((value) => typeof value === 'string' && value.length > 0)
  const scrubText = (text) => {
    let out = String(text)
    for (const secret of secrets) out = out.split(secret).join('[redacted]')
    return out
  }
  const cacheIdentity = options.cacheIdentity ?? ((url) => url)
  const logUrl = (url) => scrubText(url)

  const limiterFor = (url) => {
    let host = 'default'
    try {
      host = new URL(url).host
    } catch {
      /* keep default */
    }
    let limiter = limiters.get(host)
    if (!limiter) {
      limiter = new HostLimiter({
        minIntervalMs: defaults.rateLimitMs,
        maxConcurrent: defaults.maxConcurrentPerHost,
      })
      limiters.set(host, limiter)
    }
    return limiter
  }

  /** Perform one request (including manual redirect handling and body read). */
  const requestOnce = async (url, requestOptions) => {
    const {
      method = 'GET',
      body,
      headers = {},
      timeoutMs = defaults.timeoutMs,
      maxBytes = defaults.maxBytes,
      maxRedirects = defaults.maxRedirects,
      signal,
    } = requestOptions
    let currentUrl = url
    let redirects = 0
    const controller = new AbortController()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, timeoutMs)
    const onAbort = () => controller.abort()
    if (signal) {
      if (signal.aborted) controller.abort()
      else signal.addEventListener('abort', onAbort, { once: true })
    }
    try {
      for (;;) {
        const response = await fetchImpl(currentUrl, {
          method,
          body,
          headers: { ...defaults.headers, ...headers },
          redirect: 'manual',
          signal: controller.signal,
        })
        // Follow redirects manually so the chain length is bounded and
        // observable (and so we never silently end up on an unexpected host).
        if (response.status >= 300 && response.status < 400 && response.status !== 304) {
          const location = response.headers.get('location')
          try {
            await response.body?.cancel()
          } catch {
            /* ignore */
          }
          if (!location) throw new HttpError(`HTTP ${response.status} without Location from ${scrubText(currentUrl)}`, { status: response.status, url: currentUrl })
          if (redirects >= maxRedirects) {
            throw new HttpError(`too many redirects (${redirects + 1}) fetching ${scrubText(url)}`, {
              status: response.status,
              url: currentUrl,
            })
          }
          redirects += 1
          const nextUrl = new URL(location, currentUrl).toString()
          if (!isSafeRedirectTarget(nextUrl, currentUrl)) {
            throw new HttpError(`unsafe redirect target ${scrubText(nextUrl)}`, { status: response.status, url: currentUrl })
          }
          currentUrl = nextUrl
          logger.debug?.('http.redirect', { from: logUrl(url), to: logUrl(currentUrl), status: response.status })
          continue
        }
        // Read the body with a streaming cap.
        const contentLength = Number(response.headers.get('content-length') ?? '')
        if (Number.isFinite(contentLength) && contentLength > maxBytes) {
          try {
            await response.body?.cancel()
          } catch {
            /* ignore */
          }
          throw new MaxBytesError(
            `response from ${scrubText(currentUrl)} declares ${contentLength} bytes (limit ${maxBytes})`,
            { status: response.status, url: currentUrl },
          )
        }
        let buffer = Buffer.alloc(0)
        if (response.body && response.status !== 304 && response.status !== 204) {
          const reader = response.body.getReader()
          const chunks = []
          let total = 0
          for (;;) {
            const { done, value } = await reader.read()
            if (done) break
            if (!value) continue
            total += value.byteLength
            if (total > maxBytes) {
              try {
                await reader.cancel()
              } catch {
                /* ignore */
              }
              throw new MaxBytesError(`response from ${scrubText(currentUrl)} exceeds ${maxBytes} bytes`, {
                status: response.status,
                url: currentUrl,
              })
            }
            chunks.push(Buffer.from(value))
          }
          buffer = Buffer.concat(chunks)
        }
        stats.requests += 1
        stats.bytes += buffer.length
        return {
          status: response.status,
          headers: response.headers,
          body: buffer,
          finalUrl: currentUrl,
          redirects,
        }
      }
    } catch (error) {
      if (timedOut) {
        throw new HttpError(`timeout after ${timeoutMs}ms fetching ${scrubText(currentUrl)}`, {
          status: undefined,
          url: currentUrl,
          retryable: true,
        })
      }
      if (signal?.aborted) {
        const abortError = new Error(`cancelled while fetching ${currentUrl}`)
        abortError.name = 'AbortError'
        throw abortError
      }
      throw error
    } finally {
      clearTimeout(timer)
      if (signal) signal.removeEventListener('abort', onAbort)
    }
  }

  /**
   * Fetch a URL as a buffer/text with retries, rate limiting and cache.
   *
   * @param {string} url
   * @param {object} [requestOptions]
   * @returns {Promise<{url: string, finalUrl: string, status: number, headers: Headers,
   *   body: Buffer, text: string, encoding: string, cached: false|'fresh'|'revalidated'|'stale',
   *   requests: number, bytes: number, decompressed: boolean}>}
   */
  const fetchUrl = async (url, requestOptions = {}) => {
    const {
      useCache = defaults.useCache,
      allowStale = defaults.allowStaleCache,
      encoding,
      timeoutMs = defaults.timeoutMs,
      retries = defaults.retries,
      cacheMaxAgeMs,
      signal,
      headers = {},
      method = 'GET',
      body,
    } = requestOptions
    const startedAt = Date.now()

    // Fresh cache hit: nothing to do.
    if (useCache && method === 'GET') {
      const fresh = cacheMaxAgeMs === 0 ? null : await cache.getFresh(cacheIdentity(url))
      if (fresh) {
        const decoded = decodeBody(fresh.body, {
          contentType: fresh.meta.contentType,
          encoding,
        })
        logger.info('http.cache_hit', { url: logUrl(url), bytes: fresh.body.length, ageMs: Date.now() - Date.parse(fresh.meta.fetchedAt) })
        return {
          url,
          finalUrl: url,
          status: fresh.meta.status ?? 200,
          headers: new Headers({ 'content-type': fresh.meta.contentType ?? '' }),
          body: fresh.body,
          text: decoded.text,
          encoding: decoded.encoding,
          cached: 'fresh',
          requests: 0,
          bytes: fresh.body.length,
          decompressed: decoded.decompressed,
          durationMs: Date.now() - startedAt,
        }
      }
    }

    const cached = useCache && method === 'GET' ? await cache.get(cacheIdentity(url)) : null
    const conditionalHeaders = { ...headers }
    if (cached) {
      if (cached.meta.etag) conditionalHeaders['if-none-match'] = cached.meta.etag
      if (cached.meta.lastModified) conditionalHeaders['if-modified-since'] = cached.meta.lastModified
    }

    let lastError
    for (let attempt = 0; attempt <= retries; attempt += 1) {
      try {
        const response = await limiterFor(url).run(() =>
          requestOnce(url, {
            method,
            body,
            headers: conditionalHeaders,
            timeoutMs,
            maxBytes: requestOptions.maxBytes ?? defaults.maxBytes,
            signal,
          }),
        )
        if (response.status === 304 && cached) {
          await cache.touch(cacheIdentity(url))
          const decoded = decodeBody(cached.body, {
            contentType: cached.meta.contentType,
            encoding,
          })
          logger.info('http.not_modified', { url: logUrl(url), bytes: cached.body.length })
          return {
            url,
            finalUrl: url,
            status: 200,
            headers: new Headers({ 'content-type': cached.meta.contentType ?? '' }),
            body: cached.body,
            text: decoded.text,
            encoding: decoded.encoding,
            cached: 'revalidated',
            requests: 1,
            bytes: cached.body.length,
            decompressed: decoded.decompressed,
            durationMs: Date.now() - startedAt,
          }
        }
        if (response.status >= 200 && response.status < 300) {
          const decoded = decodeBody(response.body, {
            contentType: response.headers.get('content-type'),
            encoding,
          })
          if (useCache && method === 'GET') {
            await cache.put(cacheIdentity(url), {
              status: response.status,
              headers: response.headers,
              body: response.body,
            })
          }
          logger.info('http.fetch', {
            url: logUrl(url),
            status: response.status,
            bytes: response.body.length,
            encoding: decoded.encoding,
            durationMs: Date.now() - startedAt,
            redirects: response.redirects,
          })
          return {
            url,
            finalUrl: response.finalUrl,
            status: response.status,
            headers: response.headers,
            body: response.body,
            text: decoded.text,
            encoding: decoded.encoding,
            cached: false,
            requests: attempt + 1,
            bytes: response.body.length,
            decompressed: decoded.decompressed,
            durationMs: Date.now() - startedAt,
          }
        }
        const retryable = response.status === 408 || response.status === 425 || response.status === 429 || response.status >= 500
        const error = new HttpError(`HTTP ${response.status} fetching ${scrubText(url)}`, {
          status: response.status,
          url,
          retryable,
        })
        if (!retryable || attempt >= retries) throw error
        const retryAfter = parseRetryAfter(response.headers.get('retry-after'))
        const delay = retryAfter ?? computeBackoff(attempt, backoffBaseMs)
        logger.warn('http.retry', { url: logUrl(url), status: response.status, attempt: attempt + 1, delayMs: delay })
        await sleepImpl(delay)
      } catch (error) {
        lastError = error
        if (error?.name === 'AbortError') break
        if (attempt >= retries) break
        if (error instanceof HttpError && error.retryable === false) break
        const delay = computeBackoff(attempt, backoffBaseMs)
        logger.warn('http.retry', {
          url: logUrl(url),
          error: error instanceof Error ? error.message : String(error),
          attempt: attempt + 1,
          delayMs: delay,
        })
        await sleepImpl(delay)
      }
    }

    // Stale cache fallback: the origin is down but we may still have usable data.
    if (cached && allowStale && method === 'GET') {
      const decoded = decodeBody(cached.body, { contentType: cached.meta.contentType, encoding })
      logger.warn('http.stale_cache', {
        url: logUrl(url),
        error: lastError instanceof Error ? lastError.message : String(lastError),
        ageMs: Date.now() - Date.parse(cached.meta.fetchedAt),
      })
      return {
        url,
        finalUrl: url,
        status: cached.meta.status ?? 200,
        headers: new Headers({ 'content-type': cached.meta.contentType ?? '' }),
        body: cached.body,
        text: decoded.text,
        encoding: decoded.encoding,
        cached: 'stale',
        requests: retries + 1,
        bytes: cached.body.length,
        decompressed: decoded.decompressed,
        durationMs: Date.now() - startedAt,
        staleReason: lastError instanceof Error ? lastError.message : String(lastError),
      }
    }
    if (lastError instanceof HttpError) throw lastError
    if (lastError) {
      const wrapped = new HttpError(scrubText(lastError.message ?? String(lastError)), {
        url: scrubText(url),
        status: lastError.status,
        retryable: lastError.retryable,
      })
      wrapped.cause = lastError
      throw wrapped
    }
    throw new HttpError(`failed to fetch ${scrubText(url)}`, { url: scrubText(url) })
  }

  /** Fetch and JSON-parse, with a descriptive error on malformed JSON. */
  const fetchJson = async (url, requestOptions = {}) => {
    const response = await fetchUrl(url, requestOptions)
    try {
      return { ...response, json: JSON.parse(response.text) }
    } catch (error) {
      throw new HttpError(
        `invalid JSON from ${scrubText(url)}: ${error instanceof Error ? error.message.slice(0, 200) : String(error)}`,
        { status: response.status, url },
      )
    }
  }

  return {
    fetchUrl,
    fetchJson,
    stats,
    cache,
    logger,
    defaults,
    /** Exposed for tests/inspection. */
    get limiters() {
      return limiters
    },
  }
}
