/**
 * 32-bit FNV-1a over the UTF-8 bytes of a canonical indicator value.
 *
 * Must stay byte-for-byte compatible with the data pipeline and with the
 * documented client example in `docs/EXAMPLES.md`; the lookup shard that holds
 * an indicator is chosen with `fnv1a32(value) % meta.buckets[type]`.
 */
const encoder = new TextEncoder()

export function fnv1a32(value: string): number {
  let hash = 0x811c9dc5
  for (const byte of encoder.encode(value)) {
    hash ^= byte
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

/** Resolve the lookup shard bucket for a canonical value. */
export function bucketFor(value: string, buckets: number): number {
  if (!Number.isFinite(buckets) || buckets <= 0) return 0
  return fnv1a32(value) % Math.trunc(buckets)
}
