import { Fragment, useEffect, useMemo, useState } from 'react'
import type { IntelSourceInfo, SourceCategory, SourceStatus } from '@/types'
import { useI18n } from '@/i18n'
import { useMetaStore } from '@/state/meta'
import { loadSources } from '@/utils/api'
import { safeHost, safeHref } from '@/utils/safe-url'
import { SOURCE_CATEGORIES } from '@/utils/indicator'
import {
  ChevronRightIcon,
  DatabaseIcon,
  ExternalIcon,
  InfoIcon,
  RefreshIcon,
  SearchIcon,
  ShieldIcon,
} from '@/components/ui/icons'
import { ErrorPanel, SourceCategoryGlyph, SourceStatusPill, Spinner } from '@/components/ui/primitives'

const STATUS_ORDER: Record<SourceStatus, number> = {
  failed: 0,
  degraded: 1,
  ok: 2,
  skipped: 3,
  disabled: 4,
}

function SourceDetail({ source }: { source: IntelSourceInfo }) {
  const { t, formatDate } = useI18n()
  const homepage = safeHref(source.homepage)
  const feedUrl = safeHref(source.feedUrl)
  const licenseUrl = safeHref(source.licenseUrl)
  return (
    <div className="source-detail">
      <div className="source-detail__block">
        <span className="source-detail__label">{t('sources.detail.endpoint')}</span>
        <span className="source-detail__text">
          {feedUrl !== undefined ? (
            <a className="source-detail__link" href={feedUrl} target="_blank" rel="noreferrer">
              {source.feedUrl}
            </a>
          ) : (
            t('sources.detail.noFeed')
          )}
        </span>
        <span className="source-detail__label" style={{ marginTop: 6 }}>
          {t('sources.detail.homepage')}
        </span>
        <span className="source-detail__text">
          {homepage !== undefined ? (
            <a className="source-detail__link" href={homepage} target="_blank" rel="noreferrer">
              {safeHost(homepage) ?? homepage}
            </a>
          ) : (
            '—'
          )}
        </span>
      </div>

      <div className="source-detail__block">
        <span className="source-detail__label">{t('sources.detail.license')}</span>
        <span className="source-detail__text">
          {source.license ?? t('sources.detail.unlicensed')}
          {licenseUrl !== undefined ? (
            <>
              {' · '}
              <a className="source-detail__link" href={licenseUrl} target="_blank" rel="noreferrer">
                {safeHost(licenseUrl) ?? licenseUrl}
              </a>
            </>
          ) : null}
        </span>
        <span className="source-detail__label" style={{ marginTop: 6 }}>
          {t('sources.detail.attribution')}
        </span>
        <span className="source-detail__text">
          {source.attribution ?? t('sources.detail.noAttribution')}
        </span>
        <span className="source-detail__label" style={{ marginTop: 6 }}>
          {t('sources.detail.redistribute')}
        </span>
        <span className="source-detail__text">
          <span className={`pill ${source.redistribute ? 'pill--ok' : 'pill--expired'}`}>
            {source.redistribute ? t('common.yes') : t('common.no')}
          </span>
        </span>
      </div>

      <div className="source-detail__block">
        <span className="source-detail__label">{t('sources.detail.health')}</span>
        <div className="kv">
          <div className="kv__row">
            <span className="kv__key">{t('sources.detail.lastRun')}</span>
            <span className="kv__value mono" style={{ fontSize: 10.5 }}>
              {source.lastRun !== undefined ? formatDate(source.lastRun) : '—'}
            </span>
          </div>
          <div className="kv__row">
            <span className="kv__key">{t('sources.detail.lastSuccess')}</span>
            <span className="kv__value mono" style={{ fontSize: 10.5 }}>
              {source.lastSuccess !== undefined ? formatDate(source.lastSuccess) : '—'}
            </span>
          </div>
          <div className="kv__row">
            <span className="kv__key">{t('sources.detail.enabled')}</span>
            <span className="kv__value">
              <span className={`pill ${source.enabled ? 'pill--active' : 'pill--disabled'}`}>
                {source.enabled ? t('common.yes') : t('common.no')}
              </span>
            </span>
          </div>
        </div>
        {source.error !== undefined ? (
          <div className="source-detail__error" style={{ marginTop: 8 }}>
            <InfoIcon size={12} /> {source.error}
          </div>
        ) : null}
      </div>
    </div>
  )
}

export function SourcesPage() {
  const { t, formatNumber, formatRelative, formatDate } = useI18n()
  const meta = useMetaStore((state) => state.meta)
  const [catalog, setCatalog] = useState<IntelSourceInfo[]>([])
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)
  const [category, setCategory] = useState<SourceCategory | ''>('')
  const [statusFilter, setStatusFilter] = useState<SourceStatus | ''>('')
  const [query, setQuery] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)

  useEffect(() => {
    void useMetaStore.getState().load()
  }, [])

  useEffect(() => {
    let active = true
    setLoading(true)
    loadSources()
      .then((sources) => {
        if (active) {
          setCatalog(sources)
          setFailed(false)
        }
      })
      .catch(() => {
        if (!active) return
        const fallback = useMetaStore.getState().meta?.sources
        setCatalog(fallback ?? [])
        setFailed(fallback === undefined)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  const counts = useMemo(() => {
    const result: Record<SourceStatus, number> = { ok: 0, degraded: 0, failed: 0, skipped: 0, disabled: 0 }
    for (const source of catalog) result[source.status] += 1
    return result
  }, [catalog])

  const filtered = useMemo(() => {
    const search = query.trim().toLowerCase()
    return catalog
      .filter((source) => (category === '' ? true : source.category === category))
      .filter((source) => (statusFilter === '' ? true : source.status === statusFilter))
      .filter((source) => {
        if (search === '') return true
        return [source.id, source.name, source.homepage ?? '', source.license ?? '', source.attribution ?? '', source.language ?? '']
          .join('\n')
          .toLowerCase()
          .includes(search)
      })
      .sort((a, b) => {
        const byStatus = STATUS_ORDER[a.status] - STATUS_ORDER[b.status]
        if (byStatus !== 0) return byStatus
        return a.name.localeCompare(b.name)
      })
  }, [catalog, category, statusFilter, query])

  const redistributeCount = catalog.filter((source) => source.redistribute).length
  const licensed = catalog.filter((source) => source.license !== undefined).length

  return (
    <div className="page container">
      <header className="page-head">
        <div className="page-head__main">
          <span className="eyebrow">
            <span className="eyebrow__dot" />
            {t('sources.eyebrow')}
          </span>
          <h1 className="page-title">{t('sources.title')}</h1>
          <p className="page-lede">{t('sources.lede')}</p>
        </div>
        <div className="row">
          <span className="pill pill--ok">
            {redistributeCount}/{catalog.length} {t('sources.redistributeShort')}
          </span>
          <span className="pill">
            {licensed}/{catalog.length} {t('sources.licensedShort')}
          </span>
        </div>
      </header>

      <section className="sources-summary" aria-label={t('sources.healthLabel')}>
        {(['ok', 'degraded', 'failed', 'skipped', 'disabled'] as const).map((status) => (
          <button
            key={status}
            type="button"
            className="status-card"
            onClick={() => setStatusFilter(statusFilter === status ? '' : status)}
            aria-pressed={statusFilter === status}
            style={statusFilter === status ? { borderColor: 'var(--accent-strong)' } : undefined}
          >
            <span className="status-card__top">
              <span className="health-legend__dot" data-status={status} />
              {t(`sourceStatus.${status}`)}
            </span>
            <span className="status-card__count">{formatNumber(counts[status])}</span>
          </button>
        ))}
      </section>

      <div className="sources-toolbar">
        <div className="field" style={{ flex: '1 1 240px', maxWidth: 340 }}>
          <SearchIcon size={14} className="field__icon" />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={t('sources.searchPlaceholder')}
            aria-label={t('sources.searchPlaceholder')}
            spellCheck={false}
          />
          {query !== '' ? (
            <button
              type="button"
              className="icon-btn icon-btn--sm"
              onClick={() => setQuery('')}
              aria-label={t('common.clear')}
            >
              ×
            </button>
          ) : null}
        </div>
        <label className="select">
          <span className="sr-only">{t('sources.filterCategory')}</span>
          <select value={category} onChange={(event) => setCategory(event.target.value as SourceCategory | '')}>
            <option value="">{t('sources.filterCategory')}</option>
            {SOURCE_CATEGORIES.map((entry) => (
              <option key={entry} value={entry}>
                {t(`sourceCategory.${entry}`)}
              </option>
            ))}
          </select>
        </label>
        <label className="select">
          <span className="sr-only">{t('sources.filterStatus')}</span>
          <select
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value as SourceStatus | '')}
          >
            <option value="">{t('sources.filterStatus')}</option>
            {(['ok', 'degraded', 'failed', 'skipped', 'disabled'] as const).map((status) => (
              <option key={status} value={status}>
                {t(`sourceStatus.${status}`)}
              </option>
            ))}
          </select>
        </label>
        <span className="hint" style={{ marginInlineStart: 'auto' }}>
          {t('sources.count', { count: filtered.length, total: catalog.length })}
        </span>
      </div>

      {loading ? (
        <div className="loading-panel" role="status" aria-live="polite">
          <Spinner size={16} /> {t('sources.loading')}
        </div>
      ) : failed ? (
        <ErrorPanel title={t('sources.errorTitle')} text={t('sources.errorText')} />
      ) : (
        <>
          <div className="source-cards">
            {filtered.map((source) => {
              const isOpen = expanded === source.id
              return (
                <div className="source-card" key={source.id} data-testid="source-card" data-expanded={isOpen || undefined}>
                  <button
                    type="button"
                    className="source-card__head"
                    aria-expanded={isOpen}
                    onClick={() => setExpanded(isOpen ? null : source.id)}
                  >
                    <SourceCategoryGlyph category={source.category} size={22} />
                    <span className="source-card__title">
                      <span className="source-card__name">{source.name}</span>
                      <span className="source-card__meta">
                        {t(`sourceCategory.${source.category}`)}
                        <span className="dot-sep">·</span>
                        {source.language ?? '—'}
                        <span className="dot-sep">·</span>
                        {formatNumber(source.indicators ?? 0)}
                      </span>
                    </span>
                    <SourceStatusPill status={source.status} />
                    <span className="expand-btn" data-open={isOpen || undefined}>
                      <ChevronRightIcon size={14} />
                    </span>
                  </button>
                  {isOpen ? (
                    <div className="source-card__body">
                      <SourceDetail source={source} />
                    </div>
                  ) : null}
                </div>
              )
            })}
          </div>
          <div className="table-wrap sources-table-wrap">
            <table className="data-table sources-table" data-testid="sources-table">
            <thead>
              <tr>
                <th>{t('sources.table.source')}</th>
                <th>{t('sources.table.category')}</th>
                <th>{t('sources.table.language')}</th>
                <th>{t('sources.table.license')}</th>
                <th style={{ textAlign: 'end' }}>{t('sources.table.indicators')}</th>
                <th>{t('sources.table.lastRun')}</th>
                <th>{t('sources.table.status')}</th>
                <th>
                  <span className="sr-only">{t('sources.table.details')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8}>
                    <div className="empty" style={{ padding: '36px 16px' }}>
                      <p className="empty__title">{t('sources.emptyTitle')}</p>
                      <p className="empty__text">{t('sources.emptyText')}</p>
                      <button
                        type="button"
                        className="btn btn--secondary btn--sm"
                        onClick={() => {
                          setCategory('')
                          setStatusFilter('')
                          setQuery('')
                        }}
                      >
                        {t('sources.reset')}
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                filtered.map((source) => {
                  const homepage = safeHref(source.homepage)
                  const licenseUrl = safeHref(source.licenseUrl)
                  const isOpen = expanded === source.id
                  return (
                    <Fragment key={source.id}>
                      <tr
                        data-testid="sources-row"
                        data-clickable
                        data-expanded={isOpen || undefined}
                        onClick={() => setExpanded(isOpen ? null : source.id)}
                      >
                        <td>
                          <div className="source-name">
                            <SourceCategoryGlyph category={source.category} size={20} />
                            <div className="source-name__main">
                              <span className="source-name__label">
                                {homepage !== undefined ? (
                                  <a
                                    href={homepage}
                                    target="_blank"
                                    rel="noreferrer"
                                    onClick={(event) => event.stopPropagation()}
                                  >
                                    <span>{source.name}</span>
                                  </a>
                                ) : (
                                  <span>{source.name}</span>
                                )}
                                <span className="mono" style={{ fontSize: 9, color: 'var(--ink-4)' }}>
                                  {source.format}
                                </span>
                              </span>
                              <span className="source-name__id">{source.id}</span>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className="pill">{t(`sourceCategory.${source.category}`)}</span>
                        </td>
                        <td>
                          <span className="mono" style={{ fontSize: 10, color: 'var(--ink-3)' }}>
                            {source.language ?? '—'}
                          </span>
                        </td>
                        <td>
                          <div className="license-cell">
                            {licenseUrl !== undefined ? (
                              <a href={licenseUrl} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>
                                {source.license ?? '—'}
                              </a>
                            ) : (
                              <span style={{ color: 'var(--ink-2)' }}>{source.license ?? '—'}</span>
                            )}
                            <span>
                              {source.attribution !== undefined
                                ? truncate(source.attribution, 34)
                                : t('sources.attributionInline')}
                            </span>
                          </div>
                        </td>
                        <td style={{ textAlign: 'end' }}>
                          <span className="num" style={{ fontSize: 11 }}>
                            {source.indicators !== undefined ? formatNumber(source.indicators) : '—'}
                          </span>
                        </td>
                        <td>
                          <span className="num" style={{ fontSize: 10.5 }} title={formatDate(source.lastRun)}>
                            {source.lastRun !== undefined ? formatRelative(source.lastRun) : '—'}
                          </span>
                        </td>
                        <td>
                          <SourceStatusPill status={source.status} />
                        </td>
                        <td style={{ width: 34 }}>
                          <button
                            type="button"
                            className="expand-btn"
                            data-open={isOpen || undefined}
                            aria-expanded={isOpen}
                            aria-label={isOpen ? t('sources.collapse') : t('sources.expand')}
                            onClick={(event) => {
                              event.stopPropagation()
                              setExpanded(isOpen ? null : source.id)
                            }}
                          >
                            <ChevronRightIcon size={14} />
                          </button>
                        </td>
                      </tr>
                      {isOpen ? (
                        <tr className="source-detail-row">
                          <td colSpan={8}>
                            <SourceDetail source={source} />
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  )
                })
              )}
            </tbody>
          </table>
          </div>
        </>
      )}

      <section className="section">
        <div className="section-head">
          <div className="section-head__title">
            <h2 className="section-title">{t('sources.notesTitle')}</h2>
            <span className="section-sub">{t('sources.notesSub')}</span>
          </div>
          <a className="section-link" href="#/api">
            {t('nav.api')} <ExternalIcon size={12} />
          </a>
        </div>
        <div className="sources-notes">
          <div className="note-card">
            <span className="note-card__title">
              <ShieldIcon size={14} /> {t('sources.policyTitle')}
            </span>
            <p className="note-card__text">{t('sources.policyText')}</p>
            <ul className="note-card__list">
              <li>{t('sources.policy.point1')}</li>
              <li>{t('sources.policy.point2')}</li>
              <li>{t('sources.policy.point3')}</li>
            </ul>
          </div>
          <div className="note-card">
            <span className="note-card__title">
              <DatabaseIcon size={14} /> {t('sources.attributionTitle')}
            </span>
            {meta !== null ? (
              <>
                <p className="note-card__text">
                  {t('sources.licenseLine', { name: meta.license.name })}{' '}
                  <a href={meta.license.url} target="_blank" rel="noreferrer" style={{ color: 'var(--intel-strong)' }}>
                    {t('sources.viewLicense')}
                  </a>
                </p>
                <ul className="note-card__list">
                  {meta.attribution.map((line) => (
                    <li key={line}>{line}</li>
                  ))}
                </ul>
                <p className="note-card__text">
                  {t('sources.geoLine', { provider: meta.geo.provider, license: meta.geo.license })}{' '}
                  {meta.geo.licenseUrl !== undefined ? (
                    <a href={meta.geo.licenseUrl} target="_blank" rel="noreferrer" style={{ color: 'var(--intel-strong)' }}>
                      {t('sources.viewLicense')}
                    </a>
                  ) : null}
                </p>
              </>
            ) : (
              <div className="skeleton" style={{ height: 100 }} />
            )}
          </div>
        </div>
      </section>

      <div className="hint" style={{ marginTop: 18, display: 'flex', alignItems: 'center', gap: 7 }}>
        <RefreshIcon size={12} />
        {t('sources.syncNote')}
      </div>
    </div>
  )
}

function truncate(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`
}
