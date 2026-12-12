import { create } from 'zustand'
import type { LookupOutcome } from '@/utils/api'
import { ApiError, lookupIndicator } from '@/utils/api'

const RECENT_KEY = 'pigioc.recent'
const RECENT_LIMIT = 6

function readRecent(): string[] {
  try {
    const stored = window.sessionStorage.getItem(RECENT_KEY)
    if (!stored) return []
    const parsed = JSON.parse(stored) as unknown
    if (!Array.isArray(parsed)) return []
    return parsed.filter((value): value is string => typeof value === 'string').slice(0, RECENT_LIMIT)
  } catch {
    return []
  }
}

function writeRecent(values: readonly string[]): void {
  try {
    window.sessionStorage.setItem(RECENT_KEY, JSON.stringify(values))
  } catch {
    /* Session storage is best-effort. */
  }
}

export type LookupStatus = 'idle' | 'loading' | 'ready' | 'error'

interface LookupState {
  status: LookupStatus
  /** The raw value the current result belongs to. */
  input: string
  outcome: LookupOutcome | null
  error: string | null
  recent: string[]
  request: (raw: string) => Promise<void>
  reset: () => void
  clearRecent: () => void
}

let activeRequest = 0
let controller: AbortController | null = null

function messageFor(error: unknown): string {
  if (error instanceof ApiError) return error.kind
  return 'network'
}

function pushRecent(recent: readonly string[], input: string): string[] {
  const trimmed = input.trim()
  if (trimmed === '') return [...recent]
  const next = [trimmed, ...recent.filter((value) => value !== trimmed)].slice(0, RECENT_LIMIT)
  writeRecent(next)
  return next
}

export const useLookupStore = create<LookupState>()((set, get) => ({
  status: 'idle',
  input: '',
  outcome: null,
  error: null,
  recent: readRecent(),
  request: async (raw) => {
    const input = raw.trim()
    if (input === '') {
      get().reset()
      return
    }
    activeRequest += 1
    const requestId = activeRequest
    controller?.abort()
    controller = new AbortController()
    set({ status: 'loading', input, error: null })
    try {
      const outcome = await lookupIndicator(input, controller.signal)
      if (requestId !== activeRequest) return
      set({
        status: 'ready',
        input,
        outcome,
        error: null,
        recent: pushRecent(get().recent, input),
      })
    } catch (error) {
      if (requestId !== activeRequest) return
      if (error instanceof DOMException && error.name === 'AbortError') return
      set({ status: 'error', input, outcome: null, error: messageFor(error) })
    }
  },
  reset: () => {
    activeRequest += 1
    controller?.abort()
    controller = null
    set({ status: 'idle', input: '', outcome: null, error: null })
  },
  clearRecent: () => {
    writeRecent([])
    set({ recent: [] })
  },
}))
