import { useSyncExternalStore } from 'react'

export type RoutePath = '/' | '/lookup' | '/feed' | '/sources' | '/api'

export interface Route {
  path: RoutePath
  /** Parsed query parameters from the hash portion. */
  query: URLSearchParams
  /** Raw path portion without the leading '#'. */
  rawPath: string
  /** Full hash value without the leading '#'. */
  raw: string
  /** True when the hash did not match a known route (404). */
  unknown: boolean
}

const KNOWN_PATHS: readonly RoutePath[] = ['/', '/lookup', '/feed', '/sources', '/api']

function subscribe(callback: () => void): () => void {
  window.addEventListener('hashchange', callback)
  return () => window.removeEventListener('hashchange', callback)
}

function getSnapshot(): string {
  return window.location.hash
}

export function normalizeRoute(hash: string): Route {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash
  const question = raw.indexOf('?')
  const rawPath = (question === -1 ? raw : raw.slice(0, question)) || '/'
  const query = new URLSearchParams(question === -1 ? '' : raw.slice(question + 1))
  const normalized = rawPath.length > 1 && rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath
  if (KNOWN_PATHS.includes(normalized as RoutePath)) {
    return { path: normalized as RoutePath, query, rawPath: normalized, raw, unknown: false }
  }
  return { path: '/', query: new URLSearchParams(), rawPath: normalized, raw, unknown: true }
}

export function useRoute(): Route {
  const hash = useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
  return normalizeRoute(hash)
}

export function navigate(path: string): void {
  const target = `#${path.startsWith('/') ? path : `/${path}`}`
  if (window.location.hash === target) return
  window.location.hash = target
}

export function navigateWithQuery(path: string, query: URLSearchParams | Record<string, string>): void {
  const params = query instanceof URLSearchParams ? query : new URLSearchParams(query)
  const search = params.toString()
  navigate(search === '' ? path : `${path}?${search}`)
}

/** Replace the current history entry without triggering a hashchange. */
export function replaceUrl(path: string): void {
  const target = `#${path.startsWith('/') ? path : `/${path}`}`
  if (window.location.hash === target) return
  window.history.replaceState(null, '', target)
}

/** Set the hash without creating a history entry, but notify listeners. */
export function replaceRoute(path: string): void {
  const target = `#${path.startsWith('/') ? path : `/${path}`}`
  if (window.location.hash === target) return
  window.history.replaceState(null, '', target)
  window.dispatchEvent(new HashChangeEvent('hashchange'))
}

export function isExternalHref(href: string): boolean {
  return /^(https?:|mailto:)/.test(href)
}

// HMR safety: the router holds a store-like subscription; reload on hot swap.
if (import.meta.hot) {
  import.meta.hot.accept(() => {
    window.location.reload()
  })
}
