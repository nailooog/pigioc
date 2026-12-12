/**
 * On-disk HTTP response cache used by the crawler.
 *
 * Layout (under `.crawl-cache/`, git-ignored):
 *
 *   .crawl-cache/
 *     http/<sha256(url)>.json   response metadata (status, ETag, Last-Modified, …)
 *     http/<sha256(url)>.bin    raw response body
 *
 * The cache is intentionally fail-open: a corrupt or unreadable entry never
 * breaks a crawl, it only loses the optimisation. Bodies larger than the
 * configured cap are not stored (feeds can be large; memory/disk use must stay
 * bounded in CI).
 */

import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, readdir, rm, stat, writeFile } from 'node:fs/promises'
import path from 'node:path'

/**
 * Turn a URL into a safe, collision-resistant file name component.
 * @param {string} url
 */
export function cacheKey(url) {
  return createHash('sha256').update(url).digest('hex')
}

/** Conservative file-system-safe encoding for arbitrary identifiers. */
export function safeFileName(value) {
  return encodeURIComponent(String(value)).replace(/[!'()*]/g, (char) =>
    `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  )
}

/**
 * Conditional-GET response cache.
 */
export class HttpCache {
  /**
   * @param {object} [options]
   * @param {string} [options.dir] cache directory, defaults to `.crawl-cache/http`
   * @param {number} [options.maxBodyBytes] do not store bodies larger than this
   * @param {number} [options.maxAgeMs] serve an entry without revalidation while younger than this
   * @param {number} [options.maxEntries] prune to this many entries after writes
   * @param {number} [options.maxTotalBytes] prune largest entries above this budget
   * @param {{warn?: Function, debug?: Function}} [options.logger]
   */
  constructor(options = {}) {
    this.dir = options.dir ?? path.join('.crawl-cache', 'http')
    this.maxBodyBytes = options.maxBodyBytes ?? 32 * 1024 * 1024
    this.maxAgeMs = options.maxAgeMs ?? 6 * 60 * 60 * 1000
    this.maxEntries = options.maxEntries ?? 400
    this.maxTotalBytes = options.maxTotalBytes ?? 256 * 1024 * 1024
    this.logger = options.logger ?? {}
    this._writeCount = 0
  }

  /** @param {string} url */
  paths(url) {
    const key = cacheKey(url)
    return { meta: path.join(this.dir, `${key}.json`), body: path.join(this.dir, `${key}.bin`) }
  }

  /**
   * Read a cache entry.
   * @param {string} url
   * @returns {Promise<{meta: object, body: Buffer}|null>}
   */
  async get(url) {
    const { meta: metaPath, body: bodyPath } = this.paths(url)
    try {
      const [metaText, body] = await Promise.all([readFile(metaPath, 'utf8'), readFile(bodyPath)])
      const meta = JSON.parse(metaText)
      if (!meta || typeof meta !== 'object' || meta.url !== url) return null
      if (!Buffer.isBuffer(body) || body.length === 0) return null
      return { meta, body }
    } catch {
      return null
    }
  }

  /**
   * Return the cached body when it is younger than `maxAgeMs`.
   *
   * @param {string} url
   * @returns {Promise<{meta: object, body: Buffer}|null>}
   */
  async getFresh(url) {
    const entry = await this.get(url)
    if (!entry) return null
    const age = Date.now() - Date.parse(entry.meta.fetchedAt)
    if (!Number.isFinite(age) || age < 0 || age > this.maxAgeMs) return null
    return entry
  }

  /**
   * Store a response. Failures are logged and swallowed.
   *
   * @param {string} url
   * @param {object} response
   * @param {number} response.status
   * @param {Headers|Record<string,string>} [response.headers]
   * @param {Buffer} response.body
   * @returns {Promise<boolean>} whether the entry was written
   */
  async put(url, response) {
    try {
      if (!Buffer.isBuffer(response.body)) return false
      if (response.body.length === 0 || response.body.length > this.maxBodyBytes) return false
      const headers =
        response.headers instanceof Headers ? response.headers : new Headers(response.headers ?? {})
      const { meta: metaPath, body: bodyPath } = this.paths(url)
      await mkdir(this.dir, { recursive: true })
      const meta = {
        url,
        status: response.status ?? 200,
        fetchedAt: new Date().toISOString(),
        etag: headers.get('etag') ?? null,
        lastModified: headers.get('last-modified') ?? null,
        contentType: headers.get('content-type') ?? null,
        contentEncoding: headers.get('content-encoding') ?? null,
        bytes: response.body.length,
      }
      await writeFile(`${bodyPath}.tmp`, response.body)
      await writeFile(`${metaPath}.tmp`, JSON.stringify(meta))
      await rename(`${bodyPath}.tmp`, bodyPath)
      await rename(`${metaPath}.tmp`, metaPath)
      this._writeCount += 1
      if (this._writeCount % 20 === 0) await this.prune()
      return true
    } catch (error) {
      this.logger.warn?.({
        event: 'cache.write_failed',
        url,
        error: error instanceof Error ? error.message : String(error),
      })
      return false
    }
  }

  /** Refresh the fetch time of an entry after a `304 Not Modified`. */
  async touch(url) {
    try {
      const { meta: metaPath } = this.paths(url)
      const meta = JSON.parse(await readFile(metaPath, 'utf8'))
      meta.fetchedAt = new Date().toISOString()
      await writeFile(`${metaPath}.tmp`, JSON.stringify(meta))
      await rename(`${metaPath}.tmp`, metaPath)
    } catch {
      /* fail-open */
    }
  }

  /** Remove every cached entry (used by tests and `--no-cache` helpers). */
  async clear() {
    try {
      await rm(this.dir, { recursive: true, force: true })
    } catch {
      /* fail-open */
    }
  }

  /**
   * Bound cache size. Removes the oldest entries first, then the largest ones
   * if the byte budget is still exceeded.
   * @returns {Promise<{removed: number}>}
   */
  async prune() {
    const removed = { count: 0, bytes: 0 }
    try {
      const names = await readdir(this.dir)
      const metas = names.filter((name) => name.endsWith('.json'))
      const entries = []
      for (const name of metas) {
        try {
          const filePath = path.join(this.dir, name)
          const info = await stat(filePath)
          entries.push({ name, metaPath: filePath, mtimeMs: info.mtimeMs })
        } catch {
          /* skip unreadable */
        }
      }
      entries.sort((a, b) => a.mtimeMs - b.mtimeMs)
      const excess = entries.length - this.maxEntries
      if (excess > 0) {
        for (const entry of entries.slice(0, excess)) {
          const bodyPath = entry.metaPath.replace(/\.json$/, '.bin')
          const info = await stat(bodyPath).catch(() => null)
          await rm(entry.metaPath, { force: true }).catch(() => {})
          await rm(bodyPath, { force: true }).catch(() => {})
          removed.count += 1
          removed.bytes += info?.size ?? 0
        }
      }
      let total = 0
      const survivors = []
      for (const name of (await readdir(this.dir)).filter((item) => item.endsWith('.bin'))) {
        const filePath = path.join(this.dir, name)
        const info = await stat(filePath).catch(() => null)
        if (!info) continue
        total += info.size
        survivors.push({ filePath, size: info.size, mtimeMs: info.mtimeMs })
      }
      if (total > this.maxTotalBytes) {
        survivors.sort((a, b) => b.size - a.size)
        for (const survivor of survivors) {
          if (total <= this.maxTotalBytes) break
          await rm(survivor.filePath, { force: true }).catch(() => {})
          await rm(survivor.filePath.replace(/\.bin$/, '.json'), { force: true }).catch(() => {})
          total -= survivor.size
          removed.count += 1
          removed.bytes += survivor.size
        }
      }
    } catch {
      /* fail-open */
    }
    return removed
  }
}
