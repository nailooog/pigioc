import { create } from 'zustand'

export type ThemeMode = 'light' | 'dark' | 'system'
export type ResolvedTheme = 'light' | 'dark'

const STORAGE_KEY = 'pigioc.theme'

function systemPrefersDark(): boolean {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches
}

function readStoredMode(): ThemeMode {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY)
    if (stored === 'light' || stored === 'dark' || stored === 'system') return stored
  } catch {
    /* Storage can be unavailable. */
  }
  return 'system'
}

function resolveMode(mode: ThemeMode): ResolvedTheme {
  if (mode === 'system') return systemPrefersDark() ? 'dark' : 'light'
  return mode
}

function applyTheme(theme: ResolvedTheme): void {
  const root = document.documentElement
  root.dataset.theme = theme
  root.style.colorScheme = theme
  const meta = document.querySelector('meta[name="theme-color"]:not([media])')
  if (meta) meta.setAttribute('content', theme === 'dark' ? '#0e1114' : '#f6f4ef')
}

interface ThemeState {
  mode: ThemeMode
  resolved: ResolvedTheme
  setMode: (mode: ThemeMode) => void
  cycle: () => void
}

export const useThemeStore = create<ThemeState>()((set, get) => ({
  mode: 'system',
  resolved: 'light',
  setMode: (mode) => {
    const resolved = resolveMode(mode)
    applyTheme(resolved)
    try {
      window.localStorage.setItem(STORAGE_KEY, mode)
    } catch {
      /* Preference persistence is best-effort. */
    }
    set({ mode, resolved })
  },
  cycle: () => {
    const order: readonly ThemeMode[] = ['light', 'dark', 'system']
    const current = order.indexOf(get().mode)
    const next = order[(current + 1) % order.length] ?? 'system'
    get().setMode(next)
  },
}))

export function nextThemeMode(mode: ThemeMode): ThemeMode {
  const order: readonly ThemeMode[] = ['light', 'dark', 'system']
  const index = order.indexOf(mode)
  return order[(index + 1) % order.length] ?? 'system'
}

let initialized = false

/** Apply the stored or system theme before the first paint. */
export function initTheme(): void {
  if (initialized) return
  initialized = true
  const devOverride = import.meta.env.DEV
    ? new URLSearchParams(window.location.search).get('theme')
    : null
  const mode: ThemeMode =
    devOverride === 'light' || devOverride === 'dark' || devOverride === 'system'
      ? devOverride
      : readStoredMode()
  const resolved = resolveMode(mode)
  applyTheme(resolved)
  useThemeStore.setState({ mode, resolved })

  const media = window.matchMedia('(prefers-color-scheme: dark)')
  const onChange = () => {
    if (useThemeStore.getState().mode !== 'system') return
    const next = systemPrefersDark() ? 'dark' : 'light'
    applyTheme(next)
    useThemeStore.setState({ resolved: next })
  }
  if (typeof media.addEventListener === 'function') {
    media.addEventListener('change', onChange)
  } else {
    media.addListener(onChange)
  }
}
