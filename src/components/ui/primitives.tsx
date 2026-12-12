import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { SourceCategoryIcon, ThreatIcon, TypeIcon } from '@/icons'
import { useI18n } from '@/i18n'
import { useUiStore } from '@/state/ui'
import type {
  IocStatus,
  IocType,
  Severity,
  SourceCategory,
  SourceStatus,
  ThreatCategory,
} from '@/types'
import { copyText } from '@/utils/clipboard'
import { cx } from '@/utils/cx'
import { countryFlag } from '@/utils/format'
import { CheckIcon, CopyIcon, InfoIcon } from './icons'

/* -------------------------------------------------------------------------- */
/* Glyph slots with neutral fallbacks                                          */
/* -------------------------------------------------------------------------- */

const TYPE_SHORT: Record<IocType, string> = {
  ipv4: 'IP',
  ipv6: 'IP6',
  cidr: 'CID',
  domain: 'DOM',
  url: 'URL',
  md5: 'MD5',
  sha1: 'SH1',
  sha256: 'SH2',
  cve: 'CVE',
}

const SOURCE_SHORT: Record<SourceCategory, string> = {
  'open-ioc': 'OI',
  cert: 'CRT',
  government: 'GOV',
  vendor: 'VND',
  community: 'COM',
  wechat: 'WC',
  research: 'RSH',
}

export function TypeGlyph({ type, size = 22, bare = false }: { type: IocType; size?: number; bare?: boolean }) {
  return (
    <span
      className={cx('glyph', 'glyph--type', bare && 'glyph--bare')}
      style={{ width: size, height: size }}
      data-glyph={TYPE_SHORT[type]}
      aria-hidden="true"
    >
      <TypeIcon type={type} size={Math.round(size * 0.78)} />
    </span>
  )
}

export function SourceCategoryGlyph({ category, size = 20 }: { category: SourceCategory; size?: number }) {
  return (
    <span
      className="glyph glyph--bare"
      style={{ width: size, height: size }}
      data-glyph={SOURCE_SHORT[category]}
      aria-hidden="true"
    >
      <SourceCategoryIcon category={category} size={Math.round(size * 0.8)} />
    </span>
  )
}

export function ThreatGlyph({ category, size = 16 }: { category: ThreatCategory; size?: number }) {
  return (
    <span
      className="glyph glyph--bare"
      data-category={category}
      style={{ width: size, height: size }}
      data-glyph={category.charAt(0).toUpperCase()}
      aria-hidden="true"
    >
      <ThreatIcon category={category} size={size} />
    </span>
  )
}

/* -------------------------------------------------------------------------- */
/* Pills                                                                      */
/* -------------------------------------------------------------------------- */

export function SeverityPill({ severity }: { severity: Severity }) {
  const { t } = useI18n()
  return <span className={`pill pill--${severity}`}>{t(`severity.${severity}`)}</span>
}

export function StatusPill({ status }: { status: IocStatus }) {
  const { t } = useI18n()
  return <span className={`pill pill--${status}`}>{t(`status.${status}`)}</span>
}

export function SourceStatusPill({ status }: { status: SourceStatus }) {
  const { t } = useI18n()
  return (
    <span className={`pill pill--${status}`}>
      <span className="status-dot" data-status={status} />
      {t(`sourceStatus.${status}`)}
    </span>
  )
}

export function CategoryChip({
  category,
  count,
  as = 'span',
  icon = false,
  onClick,
}: {
  category: ThreatCategory
  count?: number
  as?: 'span' | 'button'
  icon?: boolean
  onClick?: () => void
}) {
  const { t } = useI18n()
  const content = (
    <>
      {icon ? (
        <ThreatGlyph category={category} size={14} />
      ) : (
        <span className="chip__dot" data-category={category} />
      )}
      {t(`category.${category}`)}
      {count !== undefined ? <span className="mono" style={{ color: 'var(--ink-4)', fontSize: 10 }}>{count}</span> : null}
    </>
  )
  if (as === 'button') {
    return (
      <button type="button" className="chip chip--link" data-category={category} onClick={onClick}>
        {content}
      </button>
    )
  }
  return (
    <span className="chip" data-category={category}>
      {content}
    </span>
  )
}

export function Flag({ code, name }: { code?: string; name?: string }) {
  const flag = countryFlag(code)
  if (!flag) return null
  return (
    <span className="flag" role="img" aria-label={name ?? code ?? ''}>
      {flag}
    </span>
  )
}

/* -------------------------------------------------------------------------- */
/* Meters                                                                     */
/* -------------------------------------------------------------------------- */

export function Meter({
  label,
  value,
  max = 100,
  unit,
  tone = 'intel',
  suffix,
}: {
  label: string
  value: number
  max?: number
  unit?: string
  tone?: Severity | 'intel' | 'accent'
  suffix?: string
}) {
  const ratio = max <= 0 ? 0 : Math.max(0, Math.min(1, value / max))
  return (
    <div className="meter">
      <div className="meter__head">
        <span>{label}</span>
        <span className="meter__value">
          {value}
          {suffix !== undefined ? suffix : unit !== undefined ? <span style={{ color: 'var(--ink-4)', fontSize: 10 }}> {unit}</span> : null}
        </span>
      </div>
      <div className="meter__track">
        <div
          className="meter__fill"
          style={{ width: `${ratio * 100}%` }}
          data-tone={tone === 'intel' ? 'intel' : tone}
        />
      </div>
    </div>
  )
}

export function MiniBar({ value, tone }: { value: number; tone?: 'accent' | 'intel' }) {
  return (
    <div className="bar-track">
      <div className={`bar-fill${tone === 'intel' ? ' bar-fill--intel' : ''}`} style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* Copy button                                                                */
/* -------------------------------------------------------------------------- */

export function CopyButton({
  value,
  label,
  className,
  size = 14,
}: {
  value: string
  label?: string
  className?: string
  size?: number
}) {
  const { t } = useI18n()
  const toast = useUiStore((state) => state.toast)
  const [copied, setCopied] = useState(false)
  const timer = useRef<number | null>(null)

  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
    },
    [],
  )

  const onClick = async () => {
    const ok = await copyText(value)
    toast(ok ? t('common.copied') : t('common.copyFailed'), ok ? 'default' : 'error')
    if (!ok) return
    setCopied(true)
    if (timer.current !== null) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setCopied(false), 1600)
  }

  return (
    <button
      type="button"
      className={cx('copy-btn', className)}
      onClick={() => void onClick()}
      aria-label={label ?? t('common.copy')}
      title={label ?? t('common.copy')}
      data-copied={copied || undefined}
    >
      {copied ? <CheckIcon size={size} /> : <CopyIcon size={size} />}
    </button>
  )
}

/* -------------------------------------------------------------------------- */
/* Feedback surfaces                                                          */
/* -------------------------------------------------------------------------- */

export function Spinner({ size = 14, className }: { size?: number; className?: string }) {
  return (
    <span
      className={cx('spinner', className)}
      style={{ width: size, height: size }}
      role="presentation"
      aria-hidden="true"
    />
  )
}

export function EmptyState({
  icon,
  title,
  text,
  actions,
}: {
  icon?: ReactNode
  title: string
  text?: string
  actions?: ReactNode
}) {
  return (
    <div className="empty">
      {icon !== undefined ? <div className="empty__icon">{icon}</div> : null}
      <p className="empty__title">{title}</p>
      {text !== undefined ? <p className="empty__text">{text}</p> : null}
      {actions !== undefined ? <div className="empty__actions">{actions}</div> : null}
    </div>
  )
}

export function LoadingPanel({ label }: { label: string }) {
  return (
    <div className="loading-panel" role="status" aria-live="polite">
      <Spinner size={18} />
      <span>{label}</span>
    </div>
  )
}

export function ErrorPanel({
  title,
  text,
  onRetry,
}: {
  title: string
  text?: string
  onRetry?: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="error-panel" role="alert">
      <div className="empty__icon" style={{ color: 'var(--danger)', borderColor: 'color-mix(in srgb, var(--danger) 30%, var(--border))' }}>
        <InfoIcon size={18} />
      </div>
      <p className="error-panel__title">{title}</p>
      {text !== undefined ? <p className="error-panel__text">{text}</p> : null}
      {onRetry !== undefined ? (
        <button type="button" className="btn btn--secondary btn--sm" onClick={onRetry}>
          {t('common.retry')}
        </button>
      ) : null}
    </div>
  )
}

export function CodeBlock({
  code,
  label,
  language,
}: {
  code: string
  label: string
  language?: string
}) {
  const { t } = useI18n()
  const toast = useUiStore((state) => state.toast)
  return (
    <div className="code">
      <div className="code__head">
        <span className="code__label">
          {language !== undefined ? <span style={{ color: 'var(--code-ink-2)' }}>{language}</span> : null}
          {label}
        </span>
        <button
          type="button"
          className="code__copy"
          aria-label={t('common.copy')}
          title={t('common.copy')}
          onClick={() => {
            void copyText(code).then((ok) => toast(ok ? t('common.copied') : t('common.copyFailed'), ok ? 'default' : 'error'))
          }}
        >
          <CopyIcon size={13} />
        </button>
      </div>
      <pre tabIndex={0} role="region" aria-label={label}>
        <code>{code}</code>
      </pre>
    </div>
  )
}
