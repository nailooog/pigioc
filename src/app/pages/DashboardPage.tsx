import { useEffect, useMemo, useState } from 'react'
import type { GeoCountryStat, GeoStats, Indicator, IocType, SourceStatus, ThreatCategory } from '@/types'
import { useI18n } from '@/i18n'
import { useMetaStore } from '@/state/meta'
import { navigate } from '@/app/router'
import { loadFeedPage, loadGeoStats } from '@/utils/api'
import { IOC_TYPES, SEVERITY_RANK } from '@/utils/indicator'
import { countryFlag, regionName, truncateMiddle } from '@/utils/format'
import { LookupForm } from '@/components/lookup/LookupForm'
import { MapLegend, WorldMap } from '@/components/map/WorldMap'
import {
  CategoryChip,
  Flag,
  SeverityPill,
  SourceCategoryGlyph,
  Spinner,
  TypeGlyph,
} from '@/components/ui/primitives'
import {
  ActivityIcon,
  ArrowRightIcon,
  DatabaseIcon,
  ExternalIcon,
  GlobeIcon,
  LayersIcon,
  MapPinIcon,
  RefreshIcon,
  ShieldIcon,
} from '@/components/ui/icons'

const RECENT_TYPES: readonly IocType[] = ['ipv4', 'domain', 'url', 'sha256', 'cve']

function sourceStatusCounts(sources: readonly { status: SourceStatus }[]): Record<SourceStatus, number> {
  const counts: Record<SourceStatus, number> = { ok: 0, degraded: 0, failed: 0, skipped: 0, disabled: 0 }
  for (const source of sources) counts[source.status] += 1
  return counts
}

function countryName(code: string, locale: string, fallback: string | undefined): string {
  return regionName(code, locale, fallback)
}

export function DashboardPage() {
  const {
    t,
    locale,
    formatNumber,
    formatCompact,
    formatPercent,
    formatRelative,
    formatDate,
  } = useI18n()
  const status = useMetaStore((state) => state.status)
  const meta = useMetaStore((state) => state.meta)
  const loadMeta = useMetaStore((state) => state.load)

  const [geo, setGeo] = useState<GeoStats | null>(null)
  const [geoLoading, setGeoLoading] = useState(true)
  const [recent, setRecent] = useState<Indicator[]>([])
  const [recentLoading, setRecentLoading] = useState(true)
  const [recentFailed, setRecentFailed] = useState(false)

  useEffect(() => {
    void loadMeta()
  }, [loadMeta])

  useEffect(() => {
    let active = true
    setGeoLoading(true)
    loadGeoStats()
      .then((result) => {
        if (active) setGeo(result)
      })
      .catch(() => {
        if (active) setGeo(null)
      })
      .finally(() => {
        if (active) setGeoLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  const demoRecent = recent.length === 0

  useEffect(() => {
    if (meta === null) return
    let active = true
    setRecentLoading(true)
    setRecentFailed(false)
    const types = RECENT_TYPES.filter((type) => (meta.counts.byType[type] ?? 0) > 0).slice(0, 4)
    void Promise.allSettled(types.map((type) => loadFeedPage(type, 0)))
      .then((results) => {
        if (!active) return
        const items: Indicator[] = []
        let fulfilled = 0
        for (const result of results) {
          if (result.status === 'fulfilled') {
            fulfilled += 1
            items.push(...result.value.items.slice(0, 4))
          }
        }
        items.sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen))
        setRecent(items.slice(0, 8))
        setRecentFailed(fulfilled === 0 && types.length > 0)
      })
      .finally(() => {
        if (active) setRecentLoading(false)
      })
    return () => {
      active = false
    }
  }, [meta])

  const sources = meta?.sources ?? []
  const statusCounts = useMemo(() => sourceStatusCounts(sources), [sources])
  const connected = statusCounts.ok + statusCounts.degraded

  const typeRows = useMemo(() => {
    if (meta === null) return []
    const byType = meta.counts.byType
    const hashCount = (byType.md5 ?? 0) + (byType.sha1 ?? 0) + (byType.sha256 ?? 0)
    return [
      { key: 'ipv4', label: t('type.ipv4'), count: byType.ipv4 ?? 0 },
      { key: 'domain', label: t('type.domain'), count: byType.domain ?? 0 },
      { key: 'url', label: t('type.url'), count: byType.url ?? 0 },
      { key: 'hash', label: t('feedGroup.hash'), count: hashCount },
      { key: 'cve', label: t('type.cve'), count: byType.cve ?? 0 },
    ].filter((row) => row.count > 0)
  }, [meta, t])
  const typeMax = Math.max(1, ...typeRows.map((row) => row.count))
  const presentTypeCount = useMemo(() => {
    if (meta === null) return 0
    return Object.values(meta.counts.byType).filter((value) => (value ?? 0) > 0).length
  }, [meta])

  const categoryRows = useMemo<Array<[ThreatCategory, number]>>(() => {
    if (meta === null) return []
    return Object.entries(meta.counts.byCategory)
      .filter((entry): entry is [string, number] => typeof entry[1] === 'number' && entry[1] > 0)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([category, count]) => [category as ThreatCategory, count])
  }, [meta])
  const categoryMax = Math.max(1, ...categoryRows.map((row) => row[1]))

  const topSources = useMemo(() => {
    return [...sources]
      .filter((source) => source.enabled)
      .sort((a, b) => (b.indicators ?? 0) - (a.indicators ?? 0))
      .slice(0, 6)
  }, [sources])
  const sourceMax = Math.max(1, ...topSources.map((source) => source.indicators ?? 0))

  const topCountries = useMemo<GeoCountryStat[]>(() => {
    if (geo !== null && geo.countries.length > 0) {
      return geo.countries.slice(0, 8).map((country) => ({
        ...country,
        name: regionName(country.code, locale, country.name),
      }))
    }
    if (meta === null) return []
    return Object.entries(meta.counts.byCountry)
      .filter((entry): entry is [string, number] => typeof entry[1] === 'number')
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([code, count]) => ({ code, name: countryName(code, locale, undefined), count, lat: 0, lon: 0 }))
  }, [geo, meta, locale])
  const countryMax = Math.max(1, ...topCountries.map((country) => country.count))

  const severitySegments = useMemo(() => {
    if (meta === null) return []
    const severity = meta.counts.bySeverity
    const total = Object.values(severity).reduce((sum, value) => sum + (value ?? 0), 0)
    if (total === 0) return []
    return Object.entries(severity)
      .filter((entry): entry is [string, number] => typeof entry[1] === 'number' && entry[1] > 0)
      .sort((a, b) => (SEVERITY_RANK[a[0] as keyof typeof SEVERITY_RANK] ?? 5) - (SEVERITY_RANK[b[0] as keyof typeof SEVERITY_RANK] ?? 5))
      .map(([key, value]) => ({ key, width: (value / total) * 100 }))
  }, [meta])

  const activeShare = meta !== null && meta.counts.indicators > 0 ? meta.counts.active / meta.counts.indicators : 0
  const countryTotal = geo?.countries.length ?? Object.keys(meta?.counts.byCountry ?? {}).length
  const healthy = statusCounts.ok

  const mapStats: GeoStats | null = useMemo(() => {
    if (geo !== null) return geo
    if (meta === null) return null
    return {
      schema: 1,
      generatedAt: meta.generatedAt,
      total: Object.values(meta.counts.byCountry).reduce((sum, value) => sum + value, 0),
      countries: Object.entries(meta.counts.byCountry).map(([code, count]) => ({
        code,
        name: countryName(code, locale, undefined),
        count,
        lat: 0,
        lon: 0,
      })),
    }
  }, [geo, meta, locale])

  if (status === 'error') {
    return (
      <div className="page container">
        <div className="error-panel" style={{ marginTop: 40 }} role="alert">
          <p className="error-panel__title">{t('dashboard.loadErrorTitle')}</p>
          <p className="error-panel__text">{t('dashboard.loadErrorText')}</p>
          <button type="button" className="btn btn--secondary" onClick={() => void loadMeta()}>
            {t('common.retry')}
          </button>
        </div>
      </div>
    )
  }

  return (
    <>
      <section className="hero">
        <div className="container">
          <div className="hero__grid">
            <div className="hero__copy">
              <span className="eyebrow">
                <span className="eyebrow__dot" />
                {t('dashboard.eyebrow')}
              </span>
              <h1 className="hero__title">
                {t('dashboard.title.a')}
                <span className="hero__title-em">{t('dashboard.title.em')}</span>
                {t('dashboard.title.b')}
              </h1>
              <p className="hero__lede">{t('dashboard.lede')}</p>
              <div className="hero__search">
                <LookupForm variant="hero" samples={demoRecent ? [] : recent.slice(0, 2).map((item) => item.value)} />
              </div>
            </div>

            <div className="hero__aside">
              <div className="index-card">
                <div className="index-card__head">
                  <span className="index-card__title">
                    <DatabaseIcon size={13} />
                    {t('dashboard.indexTitle')}
                  </span>
                  <span className="index-card__build">{meta !== null ? meta.buildId.slice(0, 14) : '—'}</span>
                </div>
                <div className="index-card__body">
                  {typeRows.length === 0 ? (
                    <div className="skeleton" style={{ height: 132 }} />
                  ) : (
                    typeRows.map((row) => (
                      <div className="index-row" key={row.key}>
                        <span className="index-row__label">{row.label}</span>
                        <span className="index-row__bar">
                          <span
                            className="index-row__fill"
                            style={{ width: `${Math.max(2, (row.count / typeMax) * 100)}%` }}
                          />
                        </span>
                        <span className="index-row__count">{formatCompact(row.count)}</span>
                      </div>
                    ))
                  )}
                </div>
                <div className="index-card__foot">
                  <span>{meta !== null ? t('dashboard.updatedAt', { time: formatRelative(meta.generatedAt) }) : t('common.loading')}</span>
                  <a href="#/api">
                    {t('nav.api')} <ArrowRightIcon size={11} />
                  </a>
                </div>
              </div>
              <div className="hero-note">
                <ShieldIcon size={15} className="hero-note__icon" />
                <span>
                  {t('dashboard.coverageNote', {
                    sources: formatNumber(sources.length),
                    countries: formatNumber(countryTotal),
                  })}
                </span>
              </div>
            </div>
          </div>
        </div>
      </section>

      <div className="container">
        <section className="stat-strip" aria-label={t('dashboard.statsLabel')}>
          <div className="stat" data-testid="stat-indicators">
            <span className="stat__label">
              <LayersIcon size={12} /> {t('dashboard.stat.indicators')}
            </span>
            <span className="stat__value">{meta !== null ? formatNumber(meta.counts.indicators) : '—'}</span>
            {severitySegments.length > 0 ? (
              <div className="stat__spark" aria-hidden="true">
                {severitySegments.map((segment) => (
                  <span key={segment.key} data-sev={segment.key} style={{ width: `${segment.width}%` }} />
                ))}
              </div>
            ) : (
              <span className="stat__note">{t('dashboard.stat.types', { count: IOC_TYPES.length })}</span>
            )}
            <span className="stat__note">
              {t('dashboard.stat.types', { count: presentTypeCount || IOC_TYPES.length })}
            </span>
          </div>

          <div className="stat">
            <span className="stat__label">
              <ActivityIcon size={12} /> {t('dashboard.stat.active')}
            </span>
            <span className="stat__value">{meta !== null ? formatNumber(meta.counts.active) : '—'}</span>
            <span className="stat__note">
              <b>{formatPercent(activeShare)}</b> {t('dashboard.stat.activeShare')}
            </span>
          </div>

          <div className="stat" data-testid="stat-sources">
            <span className="stat__label">
              <DatabaseIcon size={12} /> {t('dashboard.stat.sources')}
            </span>
            <span className="stat__value">{meta !== null ? formatNumber(sources.length) : '—'}</span>
            <span className="stat__note">
              <b>
                {healthy}/{sources.length}
              </b>{' '}
              {t('dashboard.stat.sourcesHealthy')}
            </span>
          </div>

          <div className="stat">
            <span className="stat__label">
              <GlobeIcon size={12} /> {t('dashboard.stat.countries')}
            </span>
            <span className="stat__value">{meta !== null ? formatNumber(countryTotal) : '—'}</span>
            <span className="stat__note">{t('dashboard.stat.countriesNote')}</span>
          </div>

          <div className="stat">
            <span className="stat__label">
              <RefreshIcon size={12} /> {t('dashboard.stat.updated')}
            </span>
            <span className="stat__value stat__value--mono">
              {meta !== null ? formatRelative(meta.generatedAt) : '—'}
            </span>
            <span className="stat__note">{meta !== null ? formatDate(meta.generatedAt) : ''}</span>
          </div>
        </section>

        <div className="stats-note">
          <span>{meta !== null ? t('dashboard.statsNote', { build: meta.buildId }) : ''}</span>
          <a className="card__link" href="#/api">
            {t('dashboard.apiLink')} <ArrowRightIcon size={12} />
          </a>
        </div>

        <section className="section">
          <div className="section-head">
            <div className="section-head__title">
              <h2 className="section-title">{t('dashboard.distribution')}</h2>
              <span className="section-sub">{t('dashboard.distributionSub')}</span>
            </div>
            <MapLegend />
          </div>
          <div className="grid grid--map">
            <div className="card">
              <div className="card__head">
                <span className="card__title">
                  <GlobeIcon size={14} className="card__title-icon" />
                  {t('dashboard.mapTitle')}
                </span>
                <span className="hint">{t('dashboard.mapHint')}</span>
              </div>
              <div className="card__body card__body--flush">
                <WorldMap
                  stats={mapStats}
                  loading={geoLoading}
                  onCountryClick={(code) => navigate(`/feed?country=${code}`)}
                />
              </div>
              <div className="card__foot">
                <span>{t('dashboard.mapFoot', { total: mapStats !== null ? formatNumber(mapStats.total) : '—' })}</span>
                <a className="card__link" href="#/feed">
                  {t('dashboard.browseFeed')} <ArrowRightIcon size={12} />
                </a>
              </div>
            </div>

            <div className="card">
              <div className="card__head">
                <span className="card__title">
                  <MapPinIcon size={14} className="card__title-icon" />
                  {t('dashboard.topCountries')}
                </span>
                <span className="card__meta">{t('dashboard.topCountriesMeta')}</span>
              </div>
              <div className="card__body">
                {topCountries.length === 0 ? (
                  <div className="skeleton" style={{ height: 240 }} />
                ) : (
                  topCountries.map((country, index) => (
                    <div className="rank-row" key={country.code}>
                      <span className="rank-row__index">{String(index + 1).padStart(2, '0')}</span>
                      <div className="rank-row__main">
                        <div className="rank-row__top">
                          <a className="rank-row__name" href={`#/feed?country=${country.code}`}>
                            <Flag code={country.code} name={country.name} />
                            <span>{country.name}</span>
                          </a>
                          <span className="rank-row__count">{formatCompact(country.count)}</span>
                        </div>
                        <div className="rank-row__track">
                          <div
                            className="rank-row__fill"
                            style={{ width: `${Math.max(2, (country.count / countryMax) * 100)}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
              <div className="card__foot">
                <span>{t('dashboard.countriesFoot')}</span>
                <a className="card__link" href="#/feed">
                  {t('common.viewAll')} <ArrowRightIcon size={12} />
                </a>
              </div>
            </div>
          </div>
        </section>

        <section className="section">
          <div className="section-head">
            <div className="section-head__title">
              <h2 className="section-title">{t('dashboard.recent')}</h2>
              <span className="section-sub">{t('dashboard.recentSub')}</span>
            </div>
            <a className="section-link" href="#/feed">
              {t('dashboard.viewFeed')} <ArrowRightIcon size={12} />
            </a>
          </div>
          <div className="card card--elevated" data-testid="dashboard-recent">
            <div className="card__body card__body--flush">
              {recentLoading ? (
                <div className="loading-panel" style={{ border: 0, borderRadius: 0 }}>
                  <Spinner size={16} />
                  {t('common.loading')}
                </div>
              ) : recent.length === 0 ? (
                <div className="loading-panel" style={{ border: 0, borderRadius: 0 }}>
                  {recentFailed ? t('dashboard.recentUnavailable') : t('dashboard.recentEmpty')}
                </div>
              ) : (
                <div className="table-wrap" style={{ border: 0, borderRadius: 0, boxShadow: 'none' }}>
                  <table className="data-table recent-table">
                    <thead>
                      <tr>
                        <th>{t('table.indicator')}</th>
                        <th>{t('table.category')}</th>
                        <th>{t('table.severity')}</th>
                        <th>{t('table.country')}</th>
                        <th>{t('table.lastSeen')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {recent.map((indicator) => (
                        <tr
                          key={`${indicator.type}:${indicator.value}`}
                          data-clickable
                          onClick={() => navigate(`/lookup?value=${encodeURIComponent(indicator.value)}`)}
                        >
                          <td>
                            <a
                              className="cell-value"
                              href={`#/lookup?value=${encodeURIComponent(indicator.value)}`}
                              onClick={(event) => event.stopPropagation()}
                            >
                              <TypeGlyph type={indicator.type} size={20} />
                              <span className="cell-value__text">
                                {truncateMiddle(indicator.defanged ?? indicator.value, 46)}
                                <span className="cell-sub">{t(`type.${indicator.type}`)}</span>
                              </span>
                            </a>
                            <span className="cell-mobile-meta">
                              <SeverityPill severity={indicator.severity} />
                              <Flag code={indicator.geo?.countryCode ?? indicator.asn?.countryCode} />
                              <span className="mono" style={{ fontSize: 10, color: 'var(--ink-4)' }}>
                                {formatRelative(indicator.lastSeen)}
                              </span>
                            </span>
                          </td>
                          <td>
                            <span className="inline-list">
                              {indicator.categories.slice(0, 2).map((category) => (
                                <CategoryChip key={category} category={category} />
                              ))}
                            </span>
                          </td>
                          <td>
                            <SeverityPill severity={indicator.severity} />
                          </td>
                          <td>
                            <span className="cell-flag">
                              {countryFlag(indicator.geo?.countryCode ?? indicator.asn?.countryCode) !== '' ? (
                                <>
                                  <Flag code={indicator.geo?.countryCode ?? indicator.asn?.countryCode} />
                                  {indicator.geo?.countryCode ?? indicator.asn?.countryCode}
                                </>
                              ) : (
                                <span className="muted">—</span>
                              )}
                            </span>
                          </td>
                          <td>
                            <span className="num" style={{ fontSize: 11 }}>
                              {formatRelative(indicator.lastSeen)}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            <div className="card__foot">
              <span>{t('dashboard.recentFoot')}</span>
              <a className="card__link" href="#/feed">
                {t('common.viewAll')} <ArrowRightIcon size={12} />
              </a>
            </div>
          </div>
        </section>

        <section className="section">
          <div className="grid grid--two">
            <div className="card">
              <div className="card__head">
                <span className="card__title">
                  <ActivityIcon size={14} className="card__title-icon" />
                  {t('dashboard.categories')}
                </span>
                <a className="card__link" href="#/feed">
                  {t('dashboard.categoriesLink')}
                </a>
              </div>
              <div className="card__body">
                {categoryRows.length === 0 ? (
                  <div className="skeleton" style={{ height: 220 }} />
                ) : (
                  categoryRows.map(([category, count]) => (
                    <div className="bar-row" key={category}>
                      <div className="bar-row__main">
                        <div className="bar-row__top">
                          <CategoryChip category={category} icon />
                          <span className="bar-row__count">{formatNumber(count)}</span>
                        </div>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${Math.max(2, (count / categoryMax) * 100)}%` }} />
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="card">
              <div className="card__head">
                <span className="card__title">
                  <DatabaseIcon size={14} className="card__title-icon" />
                  {t('dashboard.sources')}
                </span>
                <a className="card__link" href="#/sources">
                  {t('dashboard.sourcesLink')}
                </a>
              </div>
              <div className="card__body">
                {topSources.length === 0 ? (
                  <div className="skeleton" style={{ height: 220 }} />
                ) : (
                  topSources.map((source, index) => (
                    <div className="rank-row" key={source.id}>
                      <span className="rank-row__index">{String(index + 1).padStart(2, '0')}</span>
                      <div className="rank-row__main">
                        <div className="rank-row__top">
                          <a className="rank-row__name" href="#/sources">
                            <SourceCategoryGlyph category={source.category} size={17} />
                            <span>{source.name}</span>
                          </a>
                          <span className="rank-row__count">
                            {formatNumber(source.indicators ?? 0)}
                          </span>
                        </div>
                        <div className="rank-row__track">
                          <div
                            className="rank-row__fill rank-row__fill--intel"
                            style={{ width: `${Math.max(2, ((source.indicators ?? 0) / sourceMax) * 100)}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
              <div className="card__foot">
                <span>{t('dashboard.sourcesFoot')}</span>
                <a className="card__link" href="#/sources">
                  {t('common.viewAll')} <ArrowRightIcon size={12} />
                </a>
              </div>
            </div>
          </div>
        </section>

        <section className="section">
          <div className="section-head">
            <div className="section-head__title">
              <h2 className="section-title">{t('dashboard.health')}</h2>
              <span className="section-sub">{t('dashboard.healthSub')}</span>
            </div>
            <a className="section-link" href="#/sources">
              {t('dashboard.viewSources')} <ArrowRightIcon size={12} />
            </a>
          </div>
          <div className="card">
            <div className="card__body health-card__body">
              <div className="health-card__top">
                <div className="health-card__summary">
                  <span className="health-card__ratio">
                    {connected}/{sources.length}
                  </span>
                  <span className="health-card__ratio-note">{t('dashboard.healthSummary')}</span>
                </div>
                <div className="health-legend">
                  <span className="health-legend__item">
                    <span className="health-legend__dot" /> {t('sourceStatus.ok')} {statusCounts.ok}
                  </span>
                  <span className="health-legend__item">
                    <span className="health-legend__dot" data-status="degraded" /> {t('sourceStatus.degraded')}{' '}
                    {statusCounts.degraded}
                  </span>
                  <span className="health-legend__item">
                    <span className="health-legend__dot" data-status="failed" /> {t('sourceStatus.failed')}{' '}
                    {statusCounts.failed}
                  </span>
                  <span className="health-legend__item">
                    <span className="health-legend__dot" data-status="skipped" /> {t('dashboard.healthIdle')}{' '}
                    {statusCounts.skipped + statusCounts.disabled}
                  </span>
                </div>
              </div>
              {sources.length > 0 ? (
                <div className="health-strip" role="img" aria-label={t('dashboard.healthStripLabel')}>
                  {sources.map((source) => (
                    <span
                      key={source.id}
                      className="health-seg"
                      data-status={source.status}
                      title={`${source.name} · ${t(`sourceStatus.${source.status}`)}${source.error !== undefined ? ` · ${source.error}` : ''}`}
                    />
                  ))}
                </div>
              ) : (
                <div className="skeleton" style={{ height: 8 }} />
              )}
              <div className="health-names">
                {sources.slice(0, 15).map((source) => (
                  <a key={source.id} className="health-name" href="#/sources" title={source.error}>
                    <span className="status-dot" data-status={source.status} />
                    {source.name}
                  </a>
                ))}
                {sources.length > 15 ? (
                  <a className="health-name" href="#/sources">
                    +{sources.length - 15} <ExternalIcon size={9} />
                  </a>
                ) : null}
              </div>
            </div>
          </div>
        </section>
      </div>
    </>
  )
}
