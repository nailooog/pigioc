/**
 * Streaming export writers (release assets).
 *
 * All files are gzip-compressed with `node:zlib` and streamed so the builder
 * never has to hold a full serialized dataset in memory. Writes are buffered
 * (~64 KiB) to keep the per-line promise overhead low for 150k-record dumps.
 *
 * Gzip output is deterministic for a given input: Node's zlib writes a zero
 * mtime and no filename/comment fields.
 */
import { createHash } from 'node:crypto'
import { createWriteStream } from 'node:fs'
import path from 'node:path'
import { createGzip } from 'node:zlib'
import { once } from 'node:events'
import { ensureDir } from '../util.mjs'

const FLUSH_BYTES = 64 * 1024
const GZIP_LEVEL = 6

/**
 * Open a buffered gzip text writer.
 * @param {string} file destination path (`.gz`)
 * @returns {Promise<{write: (text: string) => Promise<void>, close: () => Promise<void>}>}
 */
export async function openGzipWriter(file) {
  await ensureDir(path.dirname(file))
  const out = createWriteStream(file)
  const gzip = createGzip({ level: GZIP_LEVEL })
  gzip.pipe(out)

  const outError = new Promise((_, reject) => out.once('error', reject))
  const gzipError = new Promise((_, reject) => gzip.once('error', reject))
  let failure = null
  outError.catch((error) => {
    failure = failure ?? error
  })
  gzipError.catch((error) => {
    failure = failure ?? error
  })

  let buffer = ''
  let closed = false

  const flush = async () => {
    if (failure) throw failure
    if (buffer === '') return
    const chunk = buffer
    buffer = ''
    if (!gzip.write(chunk)) {
      await Promise.race([once(gzip, 'drain'), gzipError, outError])
    }
  }

  const write = async (text) => {
    if (closed) throw new Error('writer is closed')
    if (text === '') return
    buffer += text
    if (buffer.length >= FLUSH_BYTES) await flush()
  }

  const close = async () => {
    if (closed) return
    closed = true
    await flush()
    const finished = once(out, 'finish')
    await new Promise((resolve) => gzip.end(resolve))
    await Promise.race([finished, outError, gzipError])
  }

  return { write, close }
}

/** Serialize one JSONL line. */
export function jsonLine(value) {
  return JSON.stringify(value) + '\n'
}

/**
 * Escape one CSV field (RFC 4180): quote when it contains a delimiter, quote,
 * CR/LF or leading/trailing whitespace.
 * @param {unknown} value
 */
export function csvField(value) {
  if (value === null || value === undefined) return ''
  const text = String(value)
  if (/[",\r\n]/.test(text) || /^\s|\s$/.test(text)) return `"${text.replace(/"/g, '""')}"`
  return text
}

/** Serialize one CSV row. */
export function csvRow(fields) {
  return fields.map(csvField).join(',') + '\n'
}

/**
 * Deterministic UUID-shaped identifier derived from a string (name-based
 * SHA-256). Used for STIX/MISP object ids so exports are reproducible.
 * @param {string} namespace
 * @param {string} key
 */
export function deterministicUuid(namespace, key) {
  const hex = createHash('sha256').update(`${namespace}\u0000${key}`).digest('hex')
  const variant = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`
}

/** Encode a JSON array of values for a CSV cell. */
export function csvJsonArray(values) {
  return JSON.stringify(Array.isArray(values) ? values : [])
}
