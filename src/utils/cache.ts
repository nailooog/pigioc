/**
 * Build-scoped client cache for immutable dataset artifacts.
 *
 * Every published dataset has a new `buildId`; entries from older builds are
 * pruned opportunistically so a long-lived tab cannot exhaust localStorage.
 */
const PREFIX = 'pigioc.cache.'
const META_KEY = 'pigioc.cache.meta'
const MAX_ENTRIES = 220
const MAX_BYTES = 600_000

interface Envelope<T> {
  savedAt: number
  buildId: string
  value: T
}

export interface CacheMeta {
  buildId: string
}

function storage(): Storage | null {
  try {
    return window.localStorage
  } catch {
    return null
  }
}

function keyFor(buildId: string, path: string): string {
  return `${PREFIX}${buildId}:${path}`
}

export function activeBuildId(): string | null {
  const store = storage()
  if (!store) return null
  try {
    const raw = store.getItem(META_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as CacheMeta
    return typeof parsed.buildId === 'string' ? parsed.buildId : null
  } catch {
    return null
  }
}

export function setActiveBuild(buildId: string): void {
  const store = storage()
  if (!store) return
  try {
    store.setItem(META_KEY, JSON.stringify({ buildId }))
  } catch {
    /* Best-effort. */
  }
}

export function readCache<T>(path: string): T | null {
  const store = storage()
  if (!store) return null
  const buildId = activeBuildId()
  if (!buildId) return null
  try {
    const raw = store.getItem(keyFor(buildId, path))
    if (!raw) return null
    const envelope = JSON.parse(raw) as Envelope<unknown>
    if (envelope.buildId !== buildId) return null
    return envelope.value as T
  } catch {
    return null
  }
}

export function writeCache<T>(path: string, value: T): void {
  const store = storage()
  if (!store) return
  const buildId = activeBuildId()
  if (!buildId) return
  try {
    const serialized = JSON.stringify({ savedAt: Date.now(), buildId, value } satisfies Envelope<T>)
    if (serialized.length > MAX_BYTES) return
    store.setItem(keyFor(buildId, path), serialized)
    pruneCache(buildId)
  } catch {
    /* Quota or disabled storage: the network path still works. */
  }
}

/** Drop entries from previous builds, plus the oldest entries over the cap. */
export function pruneCache(currentBuildId: string): void {
  const store = storage()
  if (!store) return
  try {
    const keys: string[] = []
    for (let index = 0; index < store.length; index += 1) {
      const key = store.key(index)
      if (key !== null && key.startsWith(PREFIX)) keys.push(key)
    }
    const stale: string[] = []
    const alive: Array<{ key: string; savedAt: number }> = []
    for (const key of keys) {
      const raw = store.getItem(key)
      if (!raw) continue
      try {
        const envelope = JSON.parse(raw) as Envelope<unknown>
        if (envelope.buildId !== currentBuildId) stale.push(key)
        else alive.push({ key, savedAt: envelope.savedAt })
      } catch {
        stale.push(key)
      }
    }
    for (const key of stale) store.removeItem(key)
    if (alive.length > MAX_ENTRIES) {
      alive.sort((a, b) => a.savedAt - b.savedAt)
      for (const entry of alive.slice(0, alive.length - MAX_ENTRIES)) store.removeItem(entry.key)
    }
  } catch {
    /* Ignore storage pruning failures. */
  }
}
