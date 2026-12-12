/**
 * Static dataset client.
 *
 * The service is a set of JSON artifacts under `data/v1/`; this module owns
 * URL resolution, retries, timeouts, build-scoped caching and the documented
 * bucket lookup. It falls back to the internal preview dataset only in a
 * development build when the real dataset is unreachable.
 */
import type {
  FeedIndex,
  FeedPage,
  GeoStats,
  Indicator,
  IntelMeta,
  IntelSourceInfo,
  IocType,
  LookupShard,
} from '@/types'
import { activeBuildId, pruneCache, readCache, setActiveBuild, writeCache } from './cache'
import {
  DEMO_GEO,
  DEMO_META,
  DEMO_SOURCES,
  demoFeedIndex,
  demoFeedPage,
  demoLookup,
  demoLookupSamples,
} from './demo'
import { bucketFor } from './fnv1a32'
import { FALLBACK_WORLD, type WorldGeoJson } from './geo'
import { normalizeInput, type NormalizedValue, type NormalizationResult } from './indicator'

/* -------------------------------------------------------------------------- */
/* Environment                                                                */
/* -------------------------------------------------------------------------- */

function withTrailingSlash(value: string): string {
  return value.endsWith('/') ? value : `${value}/`
}

const configuredBase = import.meta.env.VITE_DATA_BASE
export const DATA_BASE: string = withTrailingSlash(
  typeof configuredBase === 'string' && configuredBase.trim() !== ''
    ? configuredBase
    : `${import.meta.env.BASE_URL}data/v1/`,
)

export const WORLD_GEO_URL: string = `${import.meta.env.BASE_URL}geo/world-110m.geojson`

const FORCE_DEMO =
  import.meta.env.DEV && new URLSearchParams(window.location.search).get('demo') === '1'

const DEV_FALLBACK = import.meta.env.DEV

let demoActive = false
let metaEnvelope: MetaEnvelope | null = null
let metaPromise: Promise<MetaEnvelope> | null = null

export interface MetaEnvelope {
  meta: IntelMeta
  demo: boolean
}

export function isDemoMode(): boolean {
  return demoActive
}

/* -------------------------------------------------------------------------- */
/* Errors                                                                     */
/* -------------------------------------------------------------------------- */

export type ApiErrorKind = 'network' | 'timeout' | 'http' | 'parse'

export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly path: string
  readonly status: number | null

  constructor(kind: ApiErrorKind, path: string, message: string, status: number | null = null) {
    super(message)
    this.name = 'ApiError'
    this.kind = kind
    this.path = path
    this.status = status
  }
}

/* -------------------------------------------------------------------------- */
/* Fetching                                                                   */
/* -------------------------------------------------------------------------- */

const DEFAULT_TIMEOUT = 15_000
const RETRY_DELAYS = [180, 480] as const

function delay(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'))
      return
    }
    const timer = window.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      window.clearTimeout(timer)
      reject(new DOMException('Aborted', 'AbortError'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

interface FetchOptions {
  signal?: AbortSignal
  timeout?: number
  retries?: number
  cacheable?: boolean
}

async function requestJson<T>(path: string, options: FetchOptions = {}): Promise<T> {
  const url = new URL(DATA_BASE + path, window.location.href).href
  const retries = options.retries ?? 2
  let lastError: ApiError | null = null

  for (let attempt = 0; attempt <= retries; attempt += 1) {
    const controller = new AbortController()
    const onExternalAbort = () => controller.abort()
    options.signal?.addEventListener('abort', onExternalAbort, { once: true })
    const timer = window.setTimeout(() => controller.abort(), options.timeout ?? DEFAULT_TIMEOUT)
    try {
      const response = await fetch(url, {
        signal: controller.signal,
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
      })
      if (!response.ok) {
        const error = new ApiError(
          'http',
          path,
          `Request failed with ${response.status}`,
          response.status,
        )
        if (response.status < 500 && response.status !== 429) throw error
        lastError = error
      } else {
        try {
          return (await response.json()) as T
        } catch {
          throw new ApiError('parse', path, 'Response is not valid JSON')
        }
      }
    } catch (error) {
      if (options.signal?.aborted) throw error
      if (error instanceof ApiError) {
        if (error.kind === 'parse' || (error.status !== null && error.status < 500 && error.status !== 429)) {
          throw error
        }
        lastError = error
      } else if (error instanceof DOMException && error.name === 'AbortError') {
        lastError = new ApiError('timeout', path, 'Request timed out')
      } else {
        lastError = new ApiError('network', path, 'Network request failed')
      }
    } finally {
      window.clearTimeout(timer)
      options.signal?.removeEventListener('abort', onExternalAbort)
    }
    if (attempt < retries) {
      const wait = RETRY_DELAYS[attempt] ?? 600
      await delay(wait, options.signal)
    }
  }

  throw lastError ?? new ApiError('network', path, 'Network request failed')
}

/** Fetch a dataset artifact, reusing the build-scoped cache when allowed. */
async function datasetJson<T>(path: string, options: FetchOptions = {}): Promise<T> {
  const cacheable = options.cacheable ?? false
  if (cacheable && readCacheBuildMatches()) {
    const cached = readCache<T>(path)
    if (cached !== null) return cached
  }
  const value = await requestJson<T>(path, options)
  if (cacheable) writeCache(path, value)
  return value
}

function readCacheBuildMatches(): boolean {
  if (demoActive) return false
  const buildId = activeBuildId()
  if (buildId === null) return false
  return metaEnvelope === null || metaEnvelope.meta.buildId === buildId
}

/* -------------------------------------------------------------------------- */
/* Dataset metadata                                                           */
/* -------------------------------------------------------------------------- */

function enterDemo(): MetaEnvelope {
  demoActive = true
  return { meta: DEMO_META, demo: true }
}

/** Load (and memoize) the dataset entry point. */
export async function loadMeta(signal?: AbortSignal): Promise<MetaEnvelope> {
  if (metaEnvelope) return metaEnvelope
  if (metaPromise) return metaPromise
  if (FORCE_DEMO) {
    metaEnvelope = enterDemo()
    return metaEnvelope
  }
  metaPromise = (async () => {
    try {
      const meta = await requestJson<IntelMeta>('meta.json', { signal, retries: 1, timeout: 12_000 })
      if (meta.schema !== 1 || typeof meta.buildId !== 'string') {
        throw new ApiError('parse', 'meta.json', 'Dataset metadata has an unexpected schema')
      }
      demoActive = false
      setActiveBuild(meta.buildId)
      pruneCache(meta.buildId)
      metaEnvelope = { meta, demo: false }
      return metaEnvelope
    } catch (error) {
      if (DEV_FALLBACK && !isAbortError(error)) {
        metaEnvelope = enterDemo()
        return metaEnvelope
      }
      throw error
    } finally {
      metaPromise = null
    }
  })()
  return metaPromise
}

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError'
}

/** Retry after a failed load (used by error states). */
export function resetDataset(): void {
  metaEnvelope = null
  metaPromise = null
  demoActive = false
}

/* -------------------------------------------------------------------------- */
/* Lookup                                                                     */
/* -------------------------------------------------------------------------- */

export interface LookupOutcome {
  input: string
  /** Canonical value and detected type, when the input parsed. */
  normalized: NormalizedValue | null
  failure: Extract<NormalizationResult, { ok: false }> | null
  found: Indicator | null
  bucket: number | null
  bucketCount: number | null
  /** Whether the detected type is indexed in this dataset. */
  indexed: boolean
  demo: boolean
}

export async function lookupIndicator(raw: string, signal?: AbortSignal): Promise<LookupOutcome> {
  const input = raw.trim()
  const normalizedResult = normalizeInput(input)
  const envelope = await loadMeta(signal)
  if (!normalizedResult.ok) {
    return {
      input,
      normalized: null,
      failure: normalizedResult,
      found: null,
      bucket: null,
      bucketCount: null,
      indexed: false,
      demo: envelope.demo,
    }
  }

  const normalized = normalizedResult
  const bucketCount = envelope.meta.buckets[normalized.type] ?? 0
  if (bucketCount <= 0) {
    return {
      input,
      normalized,
      failure: null,
      found: null,
      bucket: null,
      bucketCount: null,
      indexed: false,
      demo: envelope.demo,
    }
  }

  const bucket = bucketFor(normalized.value, bucketCount)
  let found: Indicator | null = null
  if (envelope.demo) {
    found = demoLookup(normalized.type, normalized.value)
  } else {
    try {
      const shard = await datasetJson<LookupShard>(
        `lookup/${normalized.type}/${bucket}.json`,
        { signal, cacheable: true, retries: 1 },
      )
      found = shard.items[normalized.value] ?? null
    } catch (error) {
      // Only non-empty shards are published: a missing shard means this bucket
      // has no indicators, not that the lookup infrastructure failed.
      if (!(error instanceof ApiError) || error.kind !== 'http' || error.status !== 404) throw error
      found = null
    }
  }

  return {
    input,
    normalized: { value: normalized.value, type: normalized.type, notes: normalized.notes },
    failure: null,
    found,
    bucket,
    bucketCount,
    indexed: true,
    demo: envelope.demo,
  }
}

/* -------------------------------------------------------------------------- */
/* Feeds                                                                      */
/* -------------------------------------------------------------------------- */

const feedIndexMemory = new Map<IocType, FeedIndex>()
const feedPageMemory = new Map<string, FeedPage>()

function emptyFeedIndex(type: IocType, generatedAt: string): FeedIndex {
  return {
    schema: 1,
    type,
    total: 0,
    pages: 0,
    pageSize: 0,
    generatedAt,
    categories: {},
    sources: {},
    countries: {},
  }
}

function emptyFeedPage(type: IocType, page: number, generatedAt: string): FeedPage {
  return { schema: 1, type, page, pageSize: 0, total: 0, generatedAt, items: [] }
}

/**
 * A dataset may not publish every indicator type. A missing feed artifact is
 * treated as an empty type rather than a fatal error; transport failures still
 * surface so the UI can retry.
 */
function isMissingArtifact(error: unknown): boolean {
  return error instanceof ApiError && error.kind === 'http' && error.status === 404
}

export async function loadFeedIndex(type: IocType, signal?: AbortSignal): Promise<FeedIndex> {
  const envelope = await loadMeta(signal)
  if (envelope.demo) return demoFeedIndex(type)
  const cached = feedIndexMemory.get(type)
  if (cached) return cached
  try {
    const index = await datasetJson<FeedIndex>(`feeds/${type}/index.json`, {
      signal,
      cacheable: true,
      retries: 1,
    })
    feedIndexMemory.set(type, index)
    return index
  } catch (error) {
    if (!isMissingArtifact(error)) throw error
    const index = emptyFeedIndex(type, envelope.meta.generatedAt)
    feedIndexMemory.set(type, index)
    return index
  }
}

export async function loadFeedPage(type: IocType, page: number, signal?: AbortSignal): Promise<FeedPage> {
  const envelope = await loadMeta(signal)
  if (envelope.demo) return demoFeedPage(type, page)
  const key = `${type}:${page}`
  const cached = feedPageMemory.get(key)
  if (cached) return cached
  try {
    const result = await datasetJson<FeedPage>(`feeds/${type}/${page}.json`, {
      signal,
      retries: 1,
    })
    feedPageMemory.set(key, result)
    return result
  } catch (error) {
    if (!isMissingArtifact(error)) throw error
    const empty = emptyFeedPage(type, page, envelope.meta.generatedAt)
    feedPageMemory.set(key, empty)
    return empty
  }
}

/** A few real values for the lookup empty state. */
export async function loadLookupSamples(signal?: AbortSignal): Promise<string[]> {
  const envelope = await loadMeta(signal)
  if (envelope.demo) return demoLookupSamples()
  const types: readonly IocType[] = ['ipv4', 'domain', 'cve']
  const samples: string[] = []
  await Promise.all(
    types.map(async (type) => {
      try {
        const page = await loadFeedPage(type, 0, signal)
        const item = page.items[0]
        if (item) samples.push(item.value)
      } catch {
        /* Samples are decorative; ignore failures. */
      }
    }),
  )
  return samples
}

/* -------------------------------------------------------------------------- */
/* Catalogues and map data                                                    */
/* -------------------------------------------------------------------------- */

export async function loadSources(signal?: AbortSignal): Promise<IntelSourceInfo[]> {
  const envelope = await loadMeta(signal)
  if (envelope.demo) return DEMO_SOURCES
  try {
    const sources = await datasetJson<IntelSourceInfo[]>('sources.json', {
      signal,
      cacheable: true,
      retries: 1,
    })
    if (Array.isArray(sources)) return sources
  } catch (error) {
    if (!(error instanceof ApiError) || error.kind !== 'http') throw error
  }
  return envelope.meta.sources
}

export async function loadGeoStats(signal?: AbortSignal): Promise<GeoStats> {
  const envelope = await loadMeta(signal)
  if (envelope.demo) return DEMO_GEO
  return datasetJson<GeoStats>('geo/countries.json', { signal, cacheable: true, retries: 1 })
}

let worldGeoPromise: Promise<WorldGeoJson> | null = null

/** The map asset is optional: an inline outline keeps the layout intact. */
export async function loadWorldGeo(): Promise<WorldGeoJson> {
  if (worldGeoPromise) return worldGeoPromise
  worldGeoPromise = (async () => {
    try {
      const response = await fetch(WORLD_GEO_URL)
      if (!response.ok) return FALLBACK_WORLD
      const geo = (await response.json()) as WorldGeoJson
      if (!geo || !Array.isArray(geo.features) || geo.features.length === 0) return FALLBACK_WORLD
      return geo
    } catch {
      return FALLBACK_WORLD
    }
  })()
  return worldGeoPromise
}

/* -------------------------------------------------------------------------- */
/* Links                                                                      */
/* -------------------------------------------------------------------------- */

/** Absolute URL of a dataset artifact, for display and copy actions. */
export function dataUrl(path = ''): string {
  const normalized = path.startsWith('/') ? path.slice(1) : path
  return new URL(DATA_BASE + normalized, window.location.href).href
}

export function dataBaseUrl(): string {
  return new URL(DATA_BASE, window.location.href).href
}

export const SERVICE_LINKS = {
  meta: () => dataUrl('meta.json'),
  schema: () => dataUrl('schema.json'),
  openapi: () => dataUrl('openapi.yaml'),
  sources: () => dataUrl('sources.json'),
  geo: () => dataUrl('geo/countries.json'),
  feedIndex: (type: IocType) => dataUrl(`feeds/${type}/index.json`),
  feedPage: (type: IocType, page: number) => dataUrl(`feeds/${type}/${page}.json`),
  lookup: (type: IocType, bucket: number) => dataUrl(`lookup/${type}/${bucket}.json`),
} as const
