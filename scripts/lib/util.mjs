/**
 * Shared pipeline helpers: CLI parsing, logging, files, hashing and JSON.
 *
 * Small, dependency-free utilities used by `scripts/data/*` and `scripts/geo/*`.
 * The crawler has its own helpers under this directory; these are shared by the
 * enrichment/build stage only.
 */
import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream } from 'node:fs'
import fs from 'node:fs/promises'
import path from 'node:path'
import readline from 'node:readline'

export const DAY_MS = 24 * 60 * 60 * 1000

/* ------------------------------------------------------------------ logging */

const LOG_LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: 50 }

/**
 * Create a tiny leveled logger writing diagnostics to stderr and normal
 * progress messages to stdout (so `... | tee build.log` keeps diagnostics).
 * @param {string} [level]
 */
export function createLogger(level = 'info') {
  const threshold = LOG_LEVELS[level] ?? LOG_LEVELS.info
  const emit = (stream) => (msg) => stream.write(String(msg) + '\n')
  const out = emit(process.stdout)
  const err = emit(process.stderr)
  return {
    level,
    debug: (msg) => threshold <= LOG_LEVELS.debug && out(`[debug] ${msg}`),
    info: (msg) => threshold <= LOG_LEVELS.info && out(msg),
    warn: (msg) => threshold <= LOG_LEVELS.warn && err(`[warn] ${msg}`),
    error: (msg) => threshold <= LOG_LEVELS.error && err(`[error] ${msg}`),
    child: (scope) => {
      const base = createLogger(level)
      return {
        ...base,
        debug: (m) => base.debug(`[${scope}] ${m}`),
        info: (m) => base.info(`[${scope}] ${m}`),
        warn: (m) => base.warn(`[${scope}] ${m}`),
        error: (m) => base.error(`[${scope}] ${m}`),
      }
    },
  }
}

/* --------------------------------------------------------------- CLI args */

/**
 * Minimal argument parser with explicit flag specs.
 *
 * Supported forms: `--flag`, `--flag value`, `--flag=value`, `-x value`.
 * Boolean flags never consume a following token.
 *
 * @param {string[]} argv
 * @param {{values?: string[], booleans?: string[], aliases?: Record<string,string>}} spec
 * @returns {Record<string, string|boolean|undefined>}
 */
export function parseArgs(argv, spec = {}) {
  const values = new Set(spec.values ?? [])
  const booleans = new Set(spec.booleans ?? [])
  const aliases = spec.aliases ?? {}
  /** @type {Record<string, string|boolean>} */
  const result = {}
  for (let i = 0; i < argv.length; i += 1) {
    let arg = argv[i]
    if (arg === '--') break
    if (!arg.startsWith('-')) {
      throw new Error(`Unexpected positional argument: ${arg}`)
    }
    if (arg.startsWith('--')) arg = arg.slice(2)
    else arg = arg.slice(1)
    let inlineValue
    const eq = arg.indexOf('=')
    if (eq !== -1) {
      inlineValue = arg.slice(eq + 1)
      arg = arg.slice(0, eq)
    }
    const name = aliases[arg] ?? arg
    if (booleans.has(name)) {
      if (inlineValue !== undefined) {
        result[name] = inlineValue !== 'false' && inlineValue !== '0'
      } else {
        result[name] = true
      }
      continue
    }
    if (values.has(name)) {
      const value = inlineValue !== undefined ? inlineValue : argv[++i]
      if (value === undefined) throw new Error(`Missing value for --${name}`)
      result[name] = value
      continue
    }
    throw new Error(`Unknown option: --${name}`)
  }
  return result
}

export function argString(args, name, fallback) {
  const value = args[name]
  return typeof value === 'string' ? value : fallback
}

export function argNumber(args, name, fallback) {
  const value = args[name]
  if (typeof value !== 'string' || value === '') return fallback
  const n = Number(value)
  if (!Number.isFinite(n)) throw new Error(`Invalid number for --${name}: ${value}`)
  return n
}

export function argBool(args, name, fallback = false) {
  const value = args[name]
  return typeof value === 'boolean' ? value : fallback
}

/* ------------------------------------------------------------------- dates */

/** Parse an ISO-8601-ish timestamp; returns null instead of throwing. */
export function parseDate(value) {
  if (value === null || value === undefined) return null
  const text = String(value).trim()
  if (!text) return null
  const ms = Date.parse(text)
  return Number.isFinite(ms) ? new Date(ms) : null
}

export function toIso(value) {
  const date = value instanceof Date ? value : parseDate(value)
  return date ? date.toISOString() : null
}

/** Whole days between two instants, clamped to >= 0. */
export function daysBetween(later, earlier) {
  const a = later instanceof Date ? later : new Date(later)
  const b = earlier instanceof Date ? earlier : new Date(earlier)
  const ms = a.getTime() - b.getTime()
  return ms <= 0 ? 0 : ms / DAY_MS
}

/* --------------------------------------------------------------------- fs */

export async function ensureDir(dir) {
  await fs.mkdir(dir, { recursive: true })
  return dir
}

export async function readJson(file) {
  const text = await fs.readFile(file, 'utf8')
  return JSON.parse(text)
}

export async function readJsonSafe(file) {
  try {
    return await readJson(file)
  } catch (error) {
    if (error && error.code === 'ENOENT') return null
    throw error
  }
}

export async function pathExists(file) {
  try {
    await fs.access(file)
    return true
  } catch {
    return false
  }
}

/** Write a file atomically (same-filesystem temp file + rename). */
export async function writeFileAtomic(file, data) {
  await ensureDir(path.dirname(file))
  const tmp = `${file}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`
  await fs.writeFile(tmp, data)
  await fs.rename(tmp, file)
}

export async function writeJsonAtomic(file, value, space = 0) {
  await writeFileAtomic(file, JSON.stringify(value, null, space) + (space > 0 ? '\n' : ''))
}

/** Write NDJSON/JSONL content for an iterable of objects. */
export async function writeJsonLines(file, records) {
  await ensureDir(path.dirname(file))
  const chunks = []
  for (const record of records) chunks.push(JSON.stringify(record) + '\n')
  await fs.writeFile(file, chunks.join(''))
}

/** Stream a JSONL file line by line. */
export async function eachJsonLine(file, onRecord) {
  const stream = createReadStream(file, { encoding: 'utf8' })
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity })
  let lineNo = 0
  let count = 0
  const errors = []
  for await (const line of rl) {
    lineNo += 1
    const trimmed = line.trim()
    if (!trimmed) continue
    let value
    try {
      value = JSON.parse(trimmed)
    } catch (error) {
      errors.push({ line: lineNo, error: error.message })
      continue
    }
    count += 1
    await onRecord(value, lineNo)
  }
  return { count, errors }
}

/** Recursively list files under a directory (absolute paths, sorted). */
export async function walkFiles(dir) {
  const out = []
  async function walk(current) {
    const entries = await fs.readdir(current, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) await walk(full)
      else if (entry.isFile()) out.push(full)
    }
  }
  await walk(dir)
  return out
}

export async function removeDir(dir) {
  await fs.rm(dir, { recursive: true, force: true })
}

/* ------------------------------------------------------------------ hashing */

export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex')
}

export async function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = createReadStream(file)
    stream.on('error', reject)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

export async function fileSize(file) {
  const stat = await fs.stat(file)
  return stat.size
}

/* --------------------------------------------------------------- concurrency */

/** Run async tasks with bounded concurrency, preserving input order. */
export async function mapLimit(items, limit, mapper) {
  const results = new Array(items.length)
  let index = 0
  const workers = new Array(Math.max(1, Math.min(limit, items.length))).fill(0).map(async () => {
    while (index < items.length) {
      const current = index++
      results[current] = await mapper(items[current], current)
    }
  })
  await Promise.all(workers)
  return results
}

/* --------------------------------------------------------------------- misc */

export function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value))
}

export function round(value, digits = 0) {
  const factor = 10 ** digits
  return Math.round(value * factor) / factor
}

/** Deterministic numeric string sort (locale-independent). */
export function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0
}

/** Group values by a key, returning a Map of arrays. */
export function groupBy(items, keyFn) {
  const map = new Map()
  for (const item of items) {
    const key = keyFn(item)
    if (!map.has(key)) map.set(key, [])
    map.get(key).push(item)
  }
  return map
}

/** Format bytes for human-readable log lines. */
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return 'n/a'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MiB`
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GiB`
}
