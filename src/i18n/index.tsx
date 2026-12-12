/* eslint-disable react-refresh/only-export-components -- provider and hook intentionally share one module */
import { createContext, useCallback, useContext, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import {
  formatBytes as formatBytesValue,
  formatCompact as formatCompactValue,
  formatDate as formatDateValue,
  formatDateTime as formatDateTimeValue,
  formatNumber as formatNumberValue,
  formatPercent as formatPercentValue,
  formatRelative as formatRelativeValue,
} from '@/utils/format'
import enJson from './locales/en.json'

/* -------------------------------------------------------------------------- */
/* Locale registry                                                            */
/* -------------------------------------------------------------------------- */

export interface LocaleDescriptor {
  code: string
  /** Native language name, shown in the language menu. */
  name: string
  /** Compact trigger label; falls back to the uppercase code. */
  short?: string
  dir: 'ltr' | 'rtl'
}

/** Bundles shipped with the app, in menu order. Adding a locale is enough. */
export const LOCALES: readonly LocaleDescriptor[] = [
  { code: 'en', name: 'English', short: 'EN', dir: 'ltr' },
  { code: 'zh-CN', name: '简体中文', short: '中文', dir: 'ltr' },
]

const STORAGE_KEY = 'pigioc.locale'
const DEFAULT_LOCALE = 'en'

type Messages = Record<string, string>

interface MessagesMeta {
  name?: string
  dir?: 'ltr' | 'rtl'
}

interface LocaleBundle {
  messages: Messages
  meta: MessagesMeta
}

function toMessages(raw: Record<string, unknown>): Messages {
  const messages: Messages = {}
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === 'string') messages[key] = value
  }
  return messages
}

function toMeta(raw: Record<string, unknown>): MessagesMeta {
  const meta: MessagesMeta = {}
  const value = raw['_meta']
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>
    if (typeof record['name'] === 'string') meta.name = record['name']
    const dir = record['dir']
    if (dir === 'ltr' || dir === 'rtl') meta.dir = dir
  }
  return meta
}

const EN_RAW = enJson as unknown as Record<string, unknown>
const EN_MESSAGES = toMessages(EN_RAW)

const localeLoaders = import.meta.glob<Record<string, unknown>>('./locales/*.json', {
  import: 'default',
})

const localeModules = new Map<string, LocaleBundle>([['en', { messages: EN_MESSAGES, meta: toMeta(EN_RAW) }]])

async function loadLocale(code: string): Promise<LocaleBundle> {
  const cached = localeModules.get(code)
  if (cached) return cached
  const loader = localeLoaders[`./locales/${code}.json`]
  if (!loader) return { messages: EN_MESSAGES, meta: {} }
  const raw = await loader()
  const bundle: LocaleBundle = { messages: toMessages(raw), meta: toMeta(raw) }
  localeModules.set(code, bundle)
  return bundle
}

/* -------------------------------------------------------------------------- */
/* Detection                                                                  */
/* -------------------------------------------------------------------------- */

function isLocaleCode(value: string): boolean {
  return LOCALES.some((locale) => locale.code.toLowerCase() === value.toLowerCase())
}

function matchLocale(tag: string): string | null {
  const normalized = tag.toLowerCase()
  if (isLocaleCode(normalized)) {
    return LOCALES.find((entry) => entry.code.toLowerCase() === normalized)?.code ?? null
  }
  const base = normalized.split('-')[0]
  if (!base) return null
  return LOCALES.find((entry) => entry.code.toLowerCase().split('-')[0] === base)?.code ?? null
}

function readStoredLocale(): string | null {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY)
    if (stored && isLocaleCode(stored)) return stored
  } catch {
    /* Private mode. */
  }
  return null
}

function detectLocale(): string {
  const override = new URLSearchParams(window.location.search).get('lang')
  if (override) {
    const matched = matchLocale(override)
    if (matched) return matched
  }
  const stored = readStoredLocale()
  if (stored) return stored
  const languages =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language]
  for (const tag of languages) {
    if (typeof tag !== 'string' || tag === '') continue
    const matched = matchLocale(tag)
    if (matched) return matched
  }
  return DEFAULT_LOCALE
}

function applyDocumentLocale(locale: string, dir: 'ltr' | 'rtl'): void {
  const root = document.documentElement
  root.lang = locale
  root.dir = dir
}

/* -------------------------------------------------------------------------- */
/* Context                                                                    */
/* -------------------------------------------------------------------------- */

export type TranslationParams = Record<string, string | number | undefined>

export interface I18nValue {
  t: (key: string, params?: TranslationParams) => string
  locale: string
  setLocale: (code: string) => Promise<void>
  dir: 'ltr' | 'rtl'
  locales: readonly LocaleDescriptor[]
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string
  formatCompact: (value: number) => string
  formatPercent: (value: number, maximumFractionDigits?: number) => string
  formatDate: (value: string | Date | undefined) => string
  formatDateTime: (value: string | Date | undefined) => string
  formatRelative: (value: string | Date | undefined) => string
  formatBytes: (value: number | undefined) => string
}

interface I18nProviderProps {
  children: ReactNode
  initial: {
    locale: string
    messages: Messages
    meta: MessagesMeta
  }
}

const I18nContext = createContext<I18nValue | null>(null)

const pluralRulesCache = new Map<string, Intl.PluralRules>()

function pluralRulesFor(locale: string): Intl.PluralRules {
  const cached = pluralRulesCache.get(locale)
  if (cached) return cached
  const rules = new Intl.PluralRules(locale)
  pluralRulesCache.set(locale, rules)
  return rules
}

function resolveMessage(
  key: string,
  params: TranslationParams | undefined,
  locale: string,
  messages: Messages,
): string {
  const count = params !== undefined && typeof params['count'] === 'number' ? params['count'] : undefined
  const candidates: string[] = []
  if (count !== undefined) {
    const category = pluralRulesFor(locale).select(count)
    candidates.push(`${key}_${category}`, `${key}_other`, `${key}_one`, key)
  } else {
    candidates.push(key)
  }
  for (const candidate of candidates) {
    const localized = messages[candidate]
    if (localized !== undefined) return localized
    const fallback = EN_MESSAGES[candidate]
    if (fallback !== undefined) return fallback
  }
  return key
}

function interpolate(template: string, params: TranslationParams | undefined): string {
  if (!params) return template
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = params[name]
    if (value === undefined || value === null) return match
    return String(value)
  })
}

export function I18nProvider({ children, initial }: I18nProviderProps) {
  const [locale, setLocaleCode] = useState(initial.locale)
  const [messages, setMessages] = useState<Messages>(initial.messages)
  const [metaOverrides, setMetaOverrides] = useState<Record<string, MessagesMeta>>(
    initial.meta.name !== undefined || initial.meta.dir !== undefined
      ? { [initial.locale]: initial.meta }
      : {},
  )

  const dir = useMemo<'ltr' | 'rtl'>(() => {
    const override = metaOverrides[locale]?.dir
    if (override) return override
    return LOCALES.find((entry) => entry.code === locale)?.dir ?? 'ltr'
  }, [locale, metaOverrides])

  const locales = useMemo<readonly LocaleDescriptor[]>(() => {
    return LOCALES.map((entry) => {
      const override = metaOverrides[entry.code]
      return override ? { ...entry, name: override.name ?? entry.name, dir: override.dir ?? entry.dir } : entry
    })
  }, [metaOverrides])

  const setLocale = useCallback(async (code: string) => {
    const bundle = await loadLocale(code)
    const nextLocale = isLocaleCode(code)
      ? LOCALES.find((entry) => entry.code === code)?.code ?? code
      : code
    const resolvedDir = bundle.meta.dir ?? LOCALES.find((entry) => entry.code === nextLocale)?.dir ?? 'ltr'
    setMessages(bundle.messages)
    setLocaleCode(nextLocale)
    setMetaOverrides((previous) => ({ ...previous, [nextLocale]: bundle.meta }))
    try {
      window.localStorage.setItem(STORAGE_KEY, nextLocale)
    } catch {
      /* Preference persistence is best-effort. */
    }
    applyDocumentLocale(nextLocale, resolvedDir)
  }, [])

  const t = useCallback(
    (key: string, params?: TranslationParams) => {
      const template = resolveMessage(key, params, locale, messages)
      return interpolate(template, params)
    },
    [locale, messages],
  )

  const formatNumber = useCallback(
    (value: number, options?: Intl.NumberFormatOptions) => formatNumberValue(value, locale, options),
    [locale],
  )
  const formatCompact = useCallback(
    (value: number) => formatCompactValue(value, locale),
    [locale],
  )
  const formatPercent = useCallback(
    (value: number, maximumFractionDigits?: number) => formatPercentValue(value, locale, maximumFractionDigits),
    [locale],
  )
  const formatDate = useCallback(
    (value: string | Date | undefined) => formatDateValue(value, locale),
    [locale],
  )
  const formatDateTime = useCallback(
    (value: string | Date | undefined) => formatDateTimeValue(value, locale),
    [locale],
  )
  const formatRelative = useCallback(
    (value: string | Date | undefined) => formatRelativeValue(value, locale),
    [locale],
  )
  const formatBytes = useCallback(
    (value: number | undefined) => formatBytesValue(value, locale),
    [locale],
  )

  const value = useMemo<I18nValue>(
    () => ({
      t,
      locale,
      setLocale,
      dir,
      locales,
      formatNumber,
      formatCompact,
      formatPercent,
      formatDate,
      formatDateTime,
      formatRelative,
      formatBytes,
    }),
    [
      t,
      locale,
      setLocale,
      dir,
      locales,
      formatNumber,
      formatCompact,
      formatPercent,
      formatDate,
      formatDateTime,
      formatRelative,
      formatBytes,
    ],
  )

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nValue {
  const value = useContext(I18nContext)
  if (!value) throw new Error('useI18n must be used inside <I18nProvider>')
  return value
}

/** Resolve the initial locale before the first render to avoid a copy flash. */
export async function bootstrapI18n(): Promise<I18nProviderProps['initial']> {
  const locale = detectLocale()
  const bundle = await loadLocale(locale)
  const dir = bundle.meta.dir ?? LOCALES.find((entry) => entry.code === locale)?.dir ?? 'ltr'
  applyDocumentLocale(locale, dir)
  return { locale, messages: bundle.messages, meta: bundle.meta }
}

if (import.meta.hot) {
  import.meta.hot.accept(() => {
    window.location.reload()
  })
}
