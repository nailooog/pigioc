/** Locale-aware formatting helpers shared by every surface. */

const relativeUnits: ReadonlyArray<{ unit: Intl.RelativeTimeFormatUnit; ms: number }> = [
  { unit: 'year', ms: 365 * 24 * 60 * 60 * 1000 },
  { unit: 'month', ms: 30 * 24 * 60 * 60 * 1000 },
  { unit: 'week', ms: 7 * 24 * 60 * 60 * 1000 },
  { unit: 'day', ms: 24 * 60 * 60 * 1000 },
  { unit: 'hour', ms: 60 * 60 * 1000 },
  { unit: 'minute', ms: 60 * 1000 },
  { unit: 'second', ms: 1000 },
]

/** Relative time such as "2 hours ago" for an ISO timestamp. */
export function formatRelative(
  iso: string | number | Date | undefined,
  locale: string,
  now: number = Date.now(),
): string {
  if (iso === undefined || iso === null || iso === '') return ''
  const time = iso instanceof Date ? iso.getTime() : new Date(iso).getTime()
  if (!Number.isFinite(time)) return ''
  const delta = time - now
  const abs = Math.abs(delta)
  const format = new Intl.RelativeTimeFormat(locale, { numeric: 'auto', style: 'long' })
  for (const entry of relativeUnits) {
    if (abs >= entry.ms || entry.unit === 'second') {
      const rounded = Math.round(delta / entry.ms)
      return format.format(rounded, entry.unit)
    }
  }
  return ''
}

/** Short absolute date, e.g. "Dec 12, 2026". */
export function formatDate(iso: string | Date | undefined, locale: string): string {
  if (!iso) return ''
  const date = iso instanceof Date ? iso : new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  return new Intl.DateTimeFormat(locale, { year: 'numeric', month: 'short', day: 'numeric' }).format(date)
}

/** Absolute date and time without seconds. */
export function formatDateTime(iso: string | Date | undefined, locale: string): string {
  if (!iso) return ''
  const date = iso instanceof Date ? iso : new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(date)
}

export function formatNumber(value: number, locale: string, options?: Intl.NumberFormatOptions): string {
  return new Intl.NumberFormat(locale, options).format(value)
}

export function formatCompact(value: number, locale: string): string {
  return new Intl.NumberFormat(locale, { notation: 'compact', maximumFractionDigits: 1 }).format(value)
}

export function formatPercent(value: number, locale: string, maximumFractionDigits = 1): string {
  return new Intl.NumberFormat(locale, {
    style: 'percent',
    maximumFractionDigits,
  }).format(value)
}

export function formatBytes(bytes: number | undefined, locale: string): string {
  if (bytes === undefined || !Number.isFinite(bytes)) return ''
  const units = ['B', 'KB', 'MB', 'GB']
  let value = bytes
  let index = 0
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024
    index += 1
  }
  const digits = value >= 100 || index === 0 ? 0 : 1
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: digits }).format(value)} ${units[index] ?? 'B'}`
}

/** Middle-truncate long values for dense rows without losing both ends. */
export function truncateMiddle(value: string, max: number): string {
  if (value.length <= max) return value
  const side = Math.floor((max - 1) / 2)
  return `${value.slice(0, side)}…${value.slice(-side)}`
}

/** Short hash for build identifiers and checksums. */
export function shortHash(value: string | undefined, length = 10): string {
  if (!value) return ''
  return value.length <= length ? value : value.slice(0, length)
}

const regionNamesCache = new Map<string, Intl.DisplayNames | null>()

/**
 * Localized region name for an ISO alpha-2 code. Falls back to the dataset
 * name when the runtime lacks `Intl.DisplayNames`.
 */
export function regionName(code: string | undefined, locale: string, fallback?: string): string {
  const normalized = countryCode(code)
  if (!/^[A-Z]{2}$/.test(normalized)) return fallback ?? normalized
  let names = regionNamesCache.get(locale)
  if (names === undefined) {
    try {
      names = new Intl.DisplayNames([locale], { type: 'region' })
    } catch {
      names = null
    }
    regionNamesCache.set(locale, names)
  }
  const localized = names?.of(normalized)
  if (typeof localized === 'string' && localized !== '' && localized !== normalized) return localized
  return fallback ?? normalized
}

/** Normalize a country code for flags and map matching. */
export function countryCode(value: string | undefined): string {
  return (value ?? '').trim().toUpperCase()
}

/** Regional-indicator flag emoji for an ISO 3166-1 alpha-2 code. */
export function countryFlag(code: string | undefined): string {
  const normalized = countryCode(code)
  if (!/^[A-Z]{2}$/.test(normalized)) return ''
  const base = 0x1f1e6
  return String.fromCodePoint(
    base + (normalized.charCodeAt(0) - 65),
    base + (normalized.charCodeAt(1) - 65),
  )
}
