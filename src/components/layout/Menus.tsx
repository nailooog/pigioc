import { useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import { useI18n } from '@/i18n'
import { useThemeStore } from '@/state/theme'
import type { ThemeMode } from '@/state/theme'
import { cx } from '@/utils/cx'
import { CheckIcon, ChevronDownIcon, GlobeIcon, MonitorIcon, MoonIcon, SunIcon } from '@/components/ui/icons'

/** Close a popover on outside pointer-down or Escape. */
function useDismiss(open: boolean, onClose: () => void): RefObject<HTMLDivElement | null> {
  const ref = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (!open) return
    const onPointer = (event: MouseEvent) => {
      if (ref.current !== null && !ref.current.contains(event.target as Node)) onClose()
    }
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    document.addEventListener('mousedown', onPointer)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onPointer)
      document.removeEventListener('keydown', onKey)
    }
  }, [open, onClose])
  return ref
}

export function LanguageMenu() {
  const { t, locale, setLocale, locales } = useI18n()
  const [open, setOpen] = useState(false)
  const ref = useDismiss(open, () => setOpen(false))
  const current = locales.find((entry) => entry.code === locale)
  // Keep the visible short code inside the accessible name (WCAG 2.5.3).
  // Parentheses are stripped by accessibility tooling, so the code is a word.
  const languageLabel = `${current?.name ?? locale} ${current?.short ?? locale.toUpperCase()} — ${t('a11y.language')}`

  return (
    <div className="menu-wrap" ref={ref}>
      <button
        type="button"
        className="lang-trigger"
        data-testid="language-select"
        aria-label={languageLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        title={languageLabel}
        onClick={() => setOpen((value) => !value)}
      >
        <GlobeIcon size={15} />
        <span className="lang-trigger__code">{current?.short ?? current?.code.toUpperCase() ?? locale.toUpperCase()}</span>
        <ChevronDownIcon size={12} />
      </button>
      {open ? (
        <div className="menu" role="menu" aria-label={t('a11y.language')}>
          <p className="menu__label">{t('a11y.language')}</p>
          {locales.map((entry) => (
            <button
              key={entry.code}
              type="button"
              role="menuitemradio"
              aria-checked={entry.code === locale}
              className="menu__item"
              data-active={entry.code === locale || undefined}
              lang={entry.code}
              onClick={() => {
                void setLocale(entry.code)
                setOpen(false)
              }}
            >
              <span>{entry.name}</span>
              {entry.code === locale ? <CheckIcon size={13} className="menu__check" /> : null}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  )
}

const THEME_ICONS: Record<ThemeMode, typeof SunIcon> = {
  light: SunIcon,
  dark: MoonIcon,
  system: MonitorIcon,
}

const THEME_ORDER: readonly ThemeMode[] = ['light', 'dark', 'system']

export function ThemeToggle() {
  const { t } = useI18n()
  const mode = useThemeStore((state) => state.mode)
  const setMode = useThemeStore((state) => state.setMode)
  const Icon = THEME_ICONS[mode]
  const label = `${t('a11y.theme')}: ${t(`theme.${mode}`)}`

  return (
    <button
      type="button"
      className="icon-btn"
      aria-label={label}
      title={label}
      data-testid="theme-toggle"
      onClick={() => {
        const index = THEME_ORDER.indexOf(mode)
        const next = THEME_ORDER[(index + 1) % THEME_ORDER.length] ?? 'system'
        setMode(next)
      }}
    >
      <Icon size={16} />
    </button>
  )
}

export function ThemeSegmented({ compact = false }: { compact?: boolean }) {
  const { t } = useI18n()
  const mode = useThemeStore((state) => state.mode)
  const setMode = useThemeStore((state) => state.setMode)
  return (
    <div className={cx('segmented', compact && 'segmented--subtle')} role="group" aria-label={t('a11y.theme')}>
      {THEME_ORDER.map((entry) => {
        const Icon = THEME_ICONS[entry]
        return (
          <button
            key={entry}
            type="button"
            className="segmented__item"
            data-active={mode === entry || undefined}
            aria-pressed={mode === entry}
            onClick={() => setMode(entry)}
          >
            <Icon size={13} />
            <span>{t(`theme.${entry}`)}</span>
          </button>
        )
      })}
    </div>
  )
}
