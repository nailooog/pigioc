/**
 * Deterministic hash-bucket helpers shared by the static API builder, the
 * verification tooling and the local service.
 *
 * Bucket function (frozen, documented in docs/PIPELINE-CONTRACT.md):
 *
 *   bucket = fnv1a32(normalize(value)) % bucketCount[type]
 *
 * `fnv1a32` is 32-bit FNV-1a over UTF-8 bytes, implemented with Math.imul so it
 * is exactly reproducible in the browser (the UI is expected to re-implement
 * it). Bucket counts are published in `meta.json.buckets`; clients must always
 * use those values instead of hard-coding them.
 */
import { IOC_TYPES } from './canonical.mjs'

/** Maximum number of shards per type (upper bound of the adaptive table). */
export const BUCKET_MAX = {
  ipv4: 256,
  ipv6: 32,
  domain: 256,
  url: 128,
  md5: 64,
  sha1: 64,
  sha256: 64,
  cve: 32,
  cidr: 32,
}

/** Target average number of items per shard before the bucket count caps out. */
const TARGET_PER_BUCKET = 150

/**
 * 32-bit FNV-1a over the UTF-8 representation of `text`.
 * @param {string} text
 * @returns {number} unsigned 32-bit integer
 */
export function fnv1a32(text) {
  const bytes = Buffer.from(String(text), 'utf8')
  let hash = 0x811c9dc5
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= bytes[i]
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

/**
 * Adaptive bucket count for one type: a power of two in `[1, BUCKET_MAX[type]]`
 * chosen so shards stay reasonably small without exploding the file count.
 * @param {string} type
 * @param {number} count number of indicators of this type
 * @returns {number}
 */
export function adaptiveBucketCount(type, count) {
  const max = BUCKET_MAX[type] ?? 32
  if (!IOC_TYPES.includes(type)) return 1
  if (!Number.isFinite(count) || count <= 0) return 1
  const desired = Math.min(max, Math.max(1, Math.ceil(count / TARGET_PER_BUCKET)))
  let buckets = 1
  while (buckets * 2 <= desired) buckets *= 2
  return buckets
}

/**
 * Bucket index for a canonical value.
 * @param {string} type
 * @param {string} value canonical normalized value
 * @param {number} bucketCount published bucket count for the type
 * @returns {number}
 */
export function bucketOf(type, value, bucketCount) {
  const buckets = Number(bucketCount)
  if (!Number.isInteger(buckets) || buckets <= 0) {
    throw new Error(`Invalid bucket count for ${type}: ${bucketCount}`)
  }
  return fnv1a32(value) % buckets
}

/**
 * Group canonical indicators into shard maps.
 * @template T
 * @param {string} type
 * @param {T[]} items
 * @param {number} bucketCount
 * @param {(item: T) => string} valueOf
 * @returns {Map<number, T[]>}
 */
export function groupIntoBuckets(type, items, bucketCount, valueOf) {
  const buckets = new Map()
  for (const item of items) {
    const index = bucketOf(type, valueOf(item), bucketCount)
    if (!buckets.has(index)) buckets.set(index, [])
    buckets.get(index).push(item)
  }
  return buckets
}

/** Total shard file count for a set of `{type: count}` values. */
export function totalShardCount(countsByType) {
  let total = 0
  for (const [type, count] of Object.entries(countsByType)) {
    if (!count) continue
    total += adaptiveBucketCount(type, count)
  }
  return total
}
