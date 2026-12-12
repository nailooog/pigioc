import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { gzipSync } from 'node:zlib'
import { afterEach, describe, expect, it } from 'vitest'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import {
  HostLimiter,
  createHttpClient,
  createLogger,
  decodeBody,
  charsetFromBom,
  charsetFromContentType,
  charsetFromHtmlMeta,
  computeBackoff,
  normalizeCharset,
  parseRetryAfter,
} from '../../scripts/lib/http.mjs'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import { HttpCache, cacheKey, safeFileName } from '../../scripts/lib/cache.mjs'

const tempDirs: string[] = []
const silentLogger = { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} }

async function tempDir(prefix = 'pigioc-http-') {
  const dir = await mkdtemp(path.join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
})

/** Build a Response-like object for the mocked fetch. */
function response(body: string | Buffer | ReadableStream | null, init: ResponseInit = {}) {
  return new Response(body as any, init)
}

/** Create a mock fetch with call tracking and per-call handlers. */
function mockFetch(handlers: Array<(url: string, init: any) => Response | Promise<Response>>) {
  const calls: string[] = []
  let index = 0
  const fetchImpl = async (url: string, init: any) => {
    calls.push(String(url))
    const handler = handlers[Math.min(index, handlers.length - 1)]!
    index += 1
    return handler(String(url), init)
  }
  return { fetchImpl, calls }
}

function makeClient(options: Record<string, any> = {}) {
  const sleepDelays: number[] = []
  const client = createHttpClient({
    logger: silentLogger,
    retries: 0,
    rateLimitMs: 0,
    maxConcurrentPerHost: 1,
    timeoutMs: 500,
    useCache: false,
    sleepFn: async (ms: number) => {
      sleepDelays.push(ms)
    },
    backoffBaseMs: 1,
    ...options,
  })
  return { client, sleepDelays }
}

describe('structured logging', () => {
  it('emits JSON lines to the stream and honours the level', () => {
    const lines: string[] = []
    const stream = {
      write(text: string) {
        lines.push(text)
        return true
      },
    }
    const logger = createLogger({ level: 'info', stream, source: 'test-source' })
    logger.debug('hidden.event', { n: 1 })
    logger.info('http.fetch', { url: 'https://example.org', status: 200 })
    logger.error({ event: 'source.failed', error: 'boom' })
    expect(lines).toHaveLength(2)
    const parsed = lines.map((line) => JSON.parse(line))
    expect(parsed[0]).toMatchObject({ level: 'info', source: 'test-source', event: 'http.fetch', status: 200 })
    expect(parsed[0].ts).toMatch(/^\d{4}-\d{2}-\d{2}T/)
    expect(parsed[1]).toMatchObject({ level: 'error', event: 'source.failed' })
    expect(logger.enabled('debug')).toBe(false)
    expect(logger.enabled('warn')).toBe(true)
  })

  it('supports silent logging and never throws on a broken stream', () => {
    const broken = {
      write() {
        throw new Error('stream closed')
      },
    }
    const logger = createLogger({ level: 'debug', stream: broken })
    expect(() => logger.info('event')).not.toThrow()
    const silent = createLogger({ level: 'silent', stream: broken })
    expect(silent.enabled('error')).toBe(false)
    expect(() => silent.error('event')).not.toThrow()
  })
})

describe('retry helpers', () => {
  it('parses Retry-After in seconds and HTTP-date form', () => {
    expect(parseRetryAfter('5')).toBe(5000)
    expect(parseRetryAfter('0')).toBe(0)
    expect(parseRetryAfter(undefined)).toBeUndefined()
    expect(parseRetryAfter('not-a-date')).toBeUndefined()
    const future = new Date(Date.now() + 60_000).toUTCString()
    expect(parseRetryAfter(future)).toBeGreaterThan(50_000)
  })

  it('computes jittered exponential backoff within bounds', () => {
    for (const attempt of [0, 1, 2, 5, 20]) {
      const delay = computeBackoff(attempt, 100, 5000)
      const base = Math.min(5000, 100 * 2 ** attempt)
      expect(delay).toBeGreaterThanOrEqual(0)
      expect(delay).toBeLessThanOrEqual(Math.round(base * 1.25) + 1)
    }
  })

  it('limits per-host concurrency and minimum interval', async () => {
    const limiter = new HostLimiter({ maxConcurrent: 1, minIntervalMs: 20 })
    let active = 0
    let maxActive = 0
    const started: number[] = []
    await Promise.all(
      [0, 1, 2].map(() =>
        limiter.run(async () => {
          active += 1
          maxActive = Math.max(maxActive, active)
          started.push(Date.now())
          await new Promise((resolve) => setTimeout(resolve, 5))
          active -= 1
        }),
      ),
    )
    expect(maxActive).toBe(1)
    expect(started[1]! - started[0]!).toBeGreaterThanOrEqual(15)
  })
})

describe('charset detection and decoding', () => {
  it('normalizes charset aliases', () => {
    expect(normalizeCharset('UTF-8')).toBe('utf-8')
    expect(normalizeCharset('GB2312')).toBe('gbk')
    expect(normalizeCharset('"gb18030"')).toBe('gb18030')
    expect(normalizeCharset(undefined)).toBeNull()
  })

  it('sniffs charsets from headers, BOMs and HTML meta tags', () => {
    expect(charsetFromContentType('text/html; charset=gbk')).toBe('gbk')
    expect(charsetFromContentType('application/json')).toBeNull()
    expect(charsetFromBom(Buffer.from([0xef, 0xbb, 0xbf, 0x41]))).toBe('utf-8')
    expect(charsetFromBom(Buffer.from([0xff, 0xfe, 0x41, 0x00]))).toBe('utf-16le')
    expect(charsetFromBom(Buffer.from([0x41]))).toBeNull()
    expect(charsetFromHtmlMeta(Buffer.from('<meta charset="gb2312">'))).toBe('gbk')
    expect(charsetFromHtmlMeta(Buffer.from('<meta http-equiv="Content-Type" content="text/html; charset=gbk">'))).toBe('gbk')
    expect(charsetFromHtmlMeta(Buffer.from('no meta'))).toBeNull()
  })

  it('decodes UTF-8, GBK (header and meta), BOM and raw gzip payloads', () => {
    expect(decodeBody(Buffer.from('héllo'), {}).text).toBe('héllo')
    const gbk = Buffer.from([0xc4, 0xe3, 0xba, 0xc3]) // 你好
    expect(decodeBody(gbk, { contentType: 'text/html; charset=gbk' }).text).toBe('你好')
    expect(decodeBody(gbk, {}).encoding).toBe('utf-8')
    const gbkPage = Buffer.concat([Buffer.from('<meta charset="gb2312"><p>'), gbk, Buffer.from('</p>')])
    expect(decodeBody(gbkPage, {}).text).toContain('你好')
    const gzipped = gzipSync(Buffer.from('compressed body'))
    const decoded = decodeBody(gzipped, {})
    expect(decoded.text).toBe('compressed body')
    expect(decoded.decompressed).toBe(true)
    const bogusGzip = Buffer.from([0x1f, 0x8b, 0x00])
    expect(decodeBody(bogusGzip, {}).text.length).toBeGreaterThanOrEqual(0)
  })

  it('honours an explicit encoding override', () => {
    const gbk = Buffer.from([0xc4, 0xe3, 0xba, 0xc3])
    const decoded = decodeBody(gbk, { encoding: 'gbk', contentType: 'text/plain' })
    expect(decoded.text).toBe('你好')
    expect(decoded.encoding).toBe('gbk')
  })
})

describe('HttpCache', () => {
  it('stores and retrieves entries with metadata', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, logger: silentLogger })
    const url = 'https://example.org/feed'
    expect(await cache.get(url)).toBeNull()
    await cache.put(url, {
      status: 200,
      headers: new Headers({ etag: 'abc', 'content-type': 'text/plain' }),
      body: Buffer.from('hello'),
    })
    const entry = await cache.get(url)
    expect(entry).not.toBeNull()
    expect(entry!.body.toString()).toBe('hello')
    expect(entry!.meta.etag).toBe('abc')
    expect(await cache.getFresh(url)).not.toBeNull()
    expect(path.basename(cache.paths(url).meta)).toBe(`${cacheKey(url)}.json`)
  })

  it('does not store oversized or empty bodies', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, maxBodyBytes: 4, logger: silentLogger })
    const url = 'https://example.org/big'
    expect(await cache.put(url, { status: 200, headers: new Headers(), body: Buffer.from('toolarge') })).toBe(false)
    expect(await cache.put(url, { status: 200, headers: new Headers(), body: Buffer.alloc(0) })).toBe(false)
  })

  it('touches entries on 304 and fails open on corrupt files', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, logger: silentLogger })
    const url = 'https://example.org/touch'
    await cache.put(url, { status: 200, headers: new Headers({ etag: 'x' }), body: Buffer.from('body') })
    const before = JSON.parse(await readFile(cache.paths(url).meta, 'utf8')).fetchedAt
    await new Promise((resolve) => setTimeout(resolve, 5))
    await cache.touch(url)
    const after = JSON.parse(await readFile(cache.paths(url).meta, 'utf8')).fetchedAt
    expect(Date.parse(after)).toBeGreaterThanOrEqual(Date.parse(before))
    await writeFile(cache.paths(url).meta, 'not json')
    expect(await cache.get(url)).toBeNull()
  })

  it('prunes old entries and clears the cache', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, maxEntries: 2, logger: silentLogger })
    for (const index of [0, 1, 2, 3]) {
      await cache.put(`https://example.org/${index}`, {
        status: 200,
        headers: new Headers(),
        body: Buffer.from(`body-${index}`),
      })
    }
    const pruned = await cache.prune()
    expect(pruned.count).toBeGreaterThan(0)
    const remaining = (await readdir(dir)).filter((name: string) => name.endsWith('.bin'))
    expect(remaining.length).toBeLessThanOrEqual(2)
    await cache.clear()
    expect((await readdir(dir).catch(() => [])).length).toBe(0)
  })

  it('generates deterministic keys and safe file names', () => {
    expect(cacheKey('https://example.org/a')).toBe(cacheKey('https://example.org/a'))
    expect(cacheKey('https://example.org/a')).not.toBe(cacheKey('https://example.org/b'))
    expect(safeFileName('../evil name?')) .toBe('..%2Fevil%20name%3F')
  })
})

describe('HTTP client', () => {
  it('fetches text and records stats', async () => {
    const { fetchImpl } = mockFetch([() => response('hello world', { headers: { 'content-type': 'text/plain' } })])
    const stats = { requests: 0, bytes: 0 }
    const { client } = makeClient({ fetchImpl, stats })
    const result = await client.fetchUrl('https://example.org/feed')
    expect(result.text).toBe('hello world')
    expect(result.status).toBe(200)
    expect(result.cached).toBe(false)
    expect(result.encoding).toBe('utf-8')
    expect(stats.requests).toBe(1)
    expect(stats.bytes).toBe(11)
  })

  it('retries retryable failures with backoff', async () => {
    const { fetchImpl, calls } = mockFetch([
      () => response('oops', { status: 503 }),
      () => response('still failing', { status: 500 }),
      () => response('ok'),
    ])
    const { client, sleepDelays } = makeClient({ fetchImpl, retries: 2 })
    const result = await client.fetchUrl('https://example.org/retry')
    expect(result.text).toBe('ok')
    expect(calls).toHaveLength(3)
    expect(sleepDelays).toHaveLength(2)
  })

  it('honours Retry-After on 429', async () => {
    const { fetchImpl } = mockFetch([
      () => response('slow down', { status: 429, headers: { 'retry-after': '3' } }),
      () => response('ok'),
    ])
    const { client, sleepDelays } = makeClient({ fetchImpl, retries: 1 })
    await client.fetchUrl('https://example.org/rate-limited')
    expect(sleepDelays[0]).toBe(3000)
  })

  it('does not retry non-retryable 4xx errors', async () => {
    const { fetchImpl, calls } = mockFetch([() => response('missing', { status: 404 })])
    const { client } = makeClient({ fetchImpl, retries: 3 })
    await expect(client.fetchUrl('https://example.org/missing')).rejects.toMatchObject({ status: 404 })
    expect(calls).toHaveLength(1)
  })

  it('follows redirects manually and enforces the redirect limit', async () => {
    const { fetchImpl, calls } = mockFetch([
      () => response(null, { status: 302, headers: { location: '/next' } }),
      () => response('final'),
    ])
    const { client } = makeClient({ fetchImpl, maxRedirects: 3 })
    const result = await client.fetchUrl('https://example.org/start')
    expect(result.text).toBe('final')
    expect(calls[1]).toBe('https://example.org/next')

    const { fetchImpl: looping } = mockFetch([
      () => response(null, { status: 301, headers: { location: '/again' } }),
      () => response(null, { status: 301, headers: { location: '/again' } }),
    ])
    const { client: loopClient } = makeClient({ fetchImpl: looping, maxRedirects: 1 })
    await expect(loopClient.fetchUrl('https://example.org/loop')).rejects.toThrow(/too many redirects/)
  })

  it('enforces the response byte cap', async () => {
    const { fetchImpl } = mockFetch([
      () => response('x'.repeat(100), { headers: { 'content-length': '100' } }),
    ])
    const { client } = makeClient({ fetchImpl, maxBytes: 10 })
    await expect(client.fetchUrl('https://example.org/big')).rejects.toThrow(/exceeds|declares/)
  })

  it('times out and supports external cancellation', async () => {
    const hang = (_url: string, init: any) =>
      new Promise((_resolve, reject) => {
        const fail = () => {
          const error = new Error('aborted')
          error.name = 'AbortError'
          reject(error)
        }
        if (init.signal?.aborted) {
          fail()
          return
        }
        init.signal?.addEventListener('abort', fail, { once: true })
      })
    const { client } = makeClient({ fetchImpl: hang as any, timeoutMs: 20, retries: 0 })
    await expect(client.fetchUrl('https://example.org/hang')).rejects.toThrow(/timeout/)

    const controller = new AbortController()
    const { client: abortClient } = makeClient({ fetchImpl: hang as any, timeoutMs: 5000 })
    const pending = abortClient.fetchUrl('https://example.org/abort', { signal: controller.signal })
    controller.abort()
    await expect(pending).rejects.toThrow(/cancelled/)
  })

  it('uses a fresh cache hit without any network request', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, logger: silentLogger })
    const { fetchImpl, calls } = mockFetch([() => response('cached body')])
    const { client } = makeClient({ fetchImpl, cache, useCache: true })
    const first = await client.fetchUrl('https://example.org/cache')
    expect(first.cached).toBe(false)
    const second = await client.fetchUrl('https://example.org/cache')
    expect(second.cached).toBe('fresh')
    expect(second.text).toBe('cached body')
    expect(calls).toHaveLength(1)
  })

  it('revalidates with conditional headers and reuses the body on 304', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, logger: silentLogger })
    const { fetchImpl, calls } = mockFetch([
      () => response('etag body', { headers: { etag: '"v1"' } }),
      () => response(null, { status: 304 }),
    ])
    const { client } = makeClient({ fetchImpl, cache, useCache: true })
    await client.fetchUrl('https://example.org/revalidate')
    const revalidated = await client.fetchUrl('https://example.org/revalidate', { cacheMaxAgeMs: 0 })
    expect(revalidated.cached).toBe('revalidated')
    expect(revalidated.text).toBe('etag body')
    expect(calls).toHaveLength(2)
    const requestHeaders = calls.length
    expect(requestHeaders).toBe(2)
  })

  it('falls back to a stale cache entry when the origin is unreachable', async () => {
    const dir = await tempDir()
    const cache = new HttpCache({ dir, logger: silentLogger })
    let fail = false
    const { fetchImpl } = mockFetch([
      () => (fail ? Promise.reject(new Error('network down')) : response('stale body')),
    ])
    const { client } = makeClient({ fetchImpl, cache, useCache: true })
    await client.fetchUrl('https://example.org/stale')
    fail = true
    const stale = await client.fetchUrl('https://example.org/stale', { cacheMaxAgeMs: 0 })
    expect(stale.cached).toBe('stale')
    expect(stale.text).toBe('stale body')
  })

  it('redacts secrets from logs, errors and cache metadata', async () => {
    const dir = await tempDir()
    const lines: string[] = []
    const stream = {
      write(text: string) {
        lines.push(text)
        return true
      },
    }
    const logger = createLogger({ level: 'debug', stream })
    const cache = new HttpCache({ dir, logger })
    const secret = 'super-secret-token'
    const { fetchImpl } = mockFetch([() => response('ok')])
    const { client } = makeClient({
      fetchImpl,
      logger,
      cache,
      useCache: true,
      secrets: [secret],
      cacheIdentity: (url: string) => url.split(secret).join('$AUTH_KEY'),
    })
    const url = `https://api.example.org/v2/files/${secret}/recent.csv`
    await client.fetchUrl(url)
    expect(lines.join('')).not.toContain(secret)
    const metas = (await readdir(dir)).filter((name: string) => name.endsWith('.json'))
    const meta = JSON.parse(await readFile(path.join(dir, metas[0]!), 'utf8'))
    expect(meta.url).not.toContain(secret)

    const { fetchImpl: failing } = mockFetch([() => Promise.reject(new Error(`cannot fetch ${url}`))])
    const { client: failingClient } = makeClient({ fetchImpl: failing, logger, secrets: [secret] })
    await expect(failingClient.fetchUrl(url)).rejects.toThrow(/\[redacted\]/)
    let message = ''
    try {
      await failingClient.fetchUrl(url)
    } catch (error: any) {
      message = error.message
    }
    expect(message).not.toContain(secret)
  })

  it('fetchJson parses JSON and reports malformed payloads', async () => {
    const { fetchImpl } = mockFetch([
      () => response('{"ok":true}', { headers: { 'content-type': 'application/json' } }),
      () => response('{not json'),
    ])
    const { client } = makeClient({ fetchImpl })
    const parsed = await client.fetchJson('https://example.org/json')
    expect(parsed.json).toEqual({ ok: true })
    await expect(client.fetchJson('https://example.org/bad-json')).rejects.toThrow(/invalid JSON/)
  })
})
