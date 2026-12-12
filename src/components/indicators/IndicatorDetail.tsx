import { useState } from 'react'
import type { Indicator, SourceRef } from '@/types'
import { useI18n } from '@/i18n'
import { useMetaStore } from '@/state/meta'
import { bucketFor } from '@/utils/fnv1a32'
import { countryCode, regionName, truncateMiddle } from '@/utils/format'
import { displayDefanged, SEVERITY_RANK } from '@/utils/indicator'
import { safeHref } from '@/utils/safe-url'
import { SERVICE_LINKS } from '@/utils/api'
import { MiniMap } from '@/components/map/WorldMap'
import {
  CategoryChip,
  CopyButton,
  Flag,
  SeverityPill,
  SourceCategoryGlyph,
  StatusPill,
  TypeGlyph,
} from '@/components/ui/primitives'
import {
  DatabaseIcon,
  ExternalIcon,
  InfoIcon,
  MapPinIcon,
  ShieldIcon,
  SignalIcon,
} from '@/components/ui/icons'

const SEVERITY_SCORE: Record<string, number> = {
  critical: 100,
  high: 78,
  medium: 56,
  low: 34,
  info: 14,
}

function coordinate(value: number | undefined, axis: 'lat' | 'lon'): string {
  if (value === undefined || !Number.isFinite(value)) return ''
  const hemisphere = axis === 'lat' ? (value >= 0 ? 'N' : 'S') : value >= 0 ? 'E' : 'W'
  return `${Math.abs(value).toFixed(2)}°${hemisphere}`
}

function ProvenanceRow({ source }: { source: SourceRef }) {
  const { t, formatDate } = useI18n()
  const homepage = safeHref(source.url)
  const feedUrl = safeHref(source.feedUrl)
  const category = source.category ?? 'community'
  return (
    <div className="prov-row">
      <div className="prov-row__icon">
        <SourceCategoryGlyph category={category} size={20} />
      </div>
      <div className="prov-row__main">
        <div className="prov-row__top">
          {homepage !== undefined ? (
            <a className="prov-row__name" href={homepage} target="_blank" rel="noreferrer">
              {source.name ?? source.id} <ExternalIcon size={11} />
            </a>
          ) : (
            <span className="prov-row__name">{source.name ?? source.id}</span>
          )}
          <span className="pill pill--neutral">{t(`sourceCategory.${category}`)}</span>
          {source.confidence !== undefined ? (
            <span className="card__meta">{t('indicator.sourceConfidence', { value: source.confidence })}</span>
          ) : null}
        </div>
        <div className="prov-row__meta">
          {source.license !== undefined ? <span>{source.license}</span> : null}
          {feedUrl !== undefined ? (
            <a className="prov-row__feed" href={feedUrl} target="_blank" rel="noreferrer" title={feedUrl}>
              {truncateMiddle(feedUrl.replace(/^https:\/\//, ''), 48)}
            </a>
          ) : null}
        </div>
      </div>
      <div className="prov-row__dates">
        {source.firstSeen !== undefined ? (
          <span>
            {t('indicator.firstSeen')} <b>{formatDate(source.firstSeen)}</b>
          </span>
        ) : null}
        {source.lastSeen !== undefined ? (
          <span>
            {t('indicator.lastSeen')} <b>{formatDate(source.lastSeen)}</b>
          </span>
        ) : null}
      </div>
    </div>
  )
}

export function IndicatorDetail({
  indicator,
  variant = 'page',
  testId,
}: {
  indicator: Indicator
  variant?: 'page' | 'drawer'
  testId?: string
}) {
  const { t, locale, formatDateTime, formatNumber: formatLocaleNumber } = useI18n()
  const meta = useMetaStore((state) => state.meta)
  const [defanged, setDefanged] = useState(true)

  const bucketCount = meta?.buckets[indicator.type]
  const bucket = bucketCount !== undefined && bucketCount > 0 ? bucketFor(indicator.value, bucketCount) : null
  const apiUrl = bucket !== null ? SERVICE_LINKS.lookup(indicator.type, bucket) : null
  const displayValue = defanged ? displayDefanged(indicator) : indicator.value
  const valueSize = indicator.value.length > 56 ? 'hash' : indicator.value.length > 28 ? 'long' : undefined
  const geo = indicator.geo
  const asn = indicator.asn
  const country = countryCode(geo?.countryCode ?? asn?.countryCode)
  const hasGeo = geo !== undefined && (geo.lat !== undefined || geo.country !== undefined)
  const geoCountry = regionName(country, locale, geo?.country)

  return (
    <article className="lookup-result" data-testid={testId} aria-label={t('lookup.resultLabel')}>
      <header className="indicator-head">
        <div className="indicator-head__top">
          <TypeGlyph type={indicator.type} size={24} />
          <span className="indicator-head__type">{t(`type.${indicator.type}`)}</span>
          <SeverityPill severity={indicator.severity} />
          <StatusPill status={indicator.status} />
          {indicator.family !== undefined ? (
            <span className="chip chip--ghost chip--mono">{indicator.family}</span>
          ) : null}
        </div>

        <div className="indicator-head__value-row">
          <div className="indicator-value" data-size={valueSize}>
            {displayValue}
          </div>
          <div className="indicator-head__actions">
            <button
              type="button"
              className="defang-toggle"
              aria-pressed={defanged}
              title={t(defanged ? 'indicator.defangOnHint' : 'indicator.defangOffHint')}
              onClick={() => setDefanged((value) => !value)}
            >
              <ShieldIcon size={12} />
              {defanged ? t('indicator.defanged') : t('indicator.rawValue')}
            </button>
            <CopyButton value={indicator.value} label={t('indicator.copyValue')} />
          </div>
        </div>

        <div className="indicator-tags">
          {indicator.categories.map((category) => (
            <CategoryChip key={category} category={category} />
          ))}
          {indicator.tags.map((tag) => (
            <span key={tag} className="chip chip--ghost">
              #{tag}
            </span>
          ))}
          {indicator.cves?.map((cve) => (
            <a
              key={cve}
              className="chip chip--link chip--mono"
              href={`#/lookup?value=${encodeURIComponent(cve)}`}
            >
              {cve}
            </a>
          ))}
        </div>
      </header>

      <div className="meters-row">
        <div className="meter-fact">
          <span className="meter-fact__label">{t('indicator.severity')}</span>
          <span className="meter-fact__value">{t(`severity.${indicator.severity}`)}</span>
          <div className="meter-fact__track">
            <div
              className="meter-fact__fill"
              data-tone={indicator.severity}
              style={{ width: `${SEVERITY_SCORE[indicator.severity] ?? 20}%` }}
            />
          </div>
        </div>
        <div className="meter-fact">
          <span className="meter-fact__label">{t('indicator.confidence')}</span>
          <span className="meter-fact__value">
            {formatLocaleNumber(indicator.confidence)}
            <span className="meter-fact__unit">/ 100</span>
          </span>
          <div className="meter-fact__track">
            <div className="meter-fact__fill" style={{ width: `${indicator.confidence}%` }} />
          </div>
        </div>
        <div className="meter-fact">
          <span className="meter-fact__label">{t('indicator.quality')}</span>
          <span className="meter-fact__value">
            {formatLocaleNumber(indicator.quality)}
            <span className="meter-fact__unit">/ 100</span>
          </span>
          <div className="meter-fact__track">
            <div
              className="meter-fact__fill"
              data-tone="accent"
              style={{ width: `${indicator.quality}%`, background: 'var(--accent)' }}
            />
          </div>
        </div>
        <div className="meter-fact">
          <span className="meter-fact__label">{t('indicator.observations')}</span>
          <span className="meter-fact__value">
            {formatLocaleNumber(indicator.observations)}
            <span className="meter-fact__unit">{t('indicator.observationsUnit')}</span>
          </span>
          <div className="meter-fact__track">
            <div
              className="meter-fact__fill"
              data-tone="info"
              style={{ width: `${Math.min(100, indicator.observations * 8)}%` }}
            />
          </div>
        </div>
      </div>

      <div className="detail-grid">
        <div className="detail-main">
          <section className="detail-block">
            <div className="detail-block__head">
              <span className="detail-label">
                <DatabaseIcon size={13} />
                {t('indicator.provenance')}
              </span>
              <span className="card__meta">
                {t('indicator.sourcesCount', { count: indicator.sources.length })}
              </span>
            </div>
            <div className="provenance">
              {indicator.sources.map((source) => (
                <ProvenanceRow key={`${source.id}-${source.firstSeen ?? ''}`} source={source} />
              ))}
            </div>
          </section>

          <section className="detail-block">
            <div className="detail-block__head">
              <span className="detail-label">
                <InfoIcon size={13} />
                {t('indicator.record')}
              </span>
            </div>
            <div className="kv">
              <div className="kv__row">
                <span className="kv__key">{t('indicator.firstSeen')}</span>
                <span className="kv__value mono" style={{ fontSize: 11 }}>
                  {formatDateTime(indicator.firstSeen)}
                </span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('indicator.lastSeen')}</span>
                <span className="kv__value mono" style={{ fontSize: 11 }}>
                  {formatDateTime(indicator.lastSeen)}
                </span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('indicator.observations')}</span>
                <span className="kv__value mono">{formatLocaleNumber(indicator.observations)}</span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('indicator.family')}</span>
                <span className="kv__value">{indicator.family ?? t('indicator.none')}</span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('indicator.status')}</span>
                <span className="kv__value">
                  <StatusPill status={indicator.status} />
                </span>
              </div>
            </div>
          </section>

          <section className="detail-block">
            <div className="detail-block__head">
              <span className="detail-label">
                <SignalIcon size={13} />
                {t('indicator.apiAccess')}
              </span>
            </div>
            {apiUrl !== null ? (
              <div className="api-url">
                <a href={apiUrl} target="_blank" rel="noreferrer">
                  {apiUrl}
                </a>
                <CopyButton value={apiUrl} />
              </div>
            ) : (
              <p className="hint">{t('indicator.apiAccessUnavailable')}</p>
            )}
            <details className="raw-details" style={{ marginTop: 12 }}>
              <summary>{t('indicator.showJson')}</summary>
              <pre
                className="raw-json"
                tabIndex={0}
                role="region"
                aria-label={t('indicator.rawJsonLabel')}
              >
                {JSON.stringify(indicator, null, 2)}
              </pre>
            </details>
          </section>
        </div>

        <aside className="detail-aside">
          {hasGeo ? (
            <section className="detail-block">
              <div className="detail-block__head">
                <span className="detail-label">
                  <MapPinIcon size={13} />
                  {t('indicator.geo')}
                </span>
              </div>
              <div className="geo-panel">
                <div className="geo-panel__country">
                  <div className="geo-panel__flag">
                    <Flag code={country} name={geoCountry} />
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <div className="geo-panel__name">{geoCountry}</div>
                    <div className="geo-panel__sub">
                      {[geo?.region, geo?.city].filter((part): part is string => typeof part === 'string' && part !== '').join(', ') ||
                        t('indicator.geoUnknown')}
                    </div>
                  </div>
                </div>
                <div className="geo-panel__coords">
                  {geo?.lat !== undefined ? <span>{coordinate(geo.lat, 'lat')}</span> : null}
                  {geo?.lon !== undefined ? <span>{coordinate(geo.lon, 'lon')}</span> : null}
                  {geo?.accuracyKm !== undefined ? (
                    <span className="muted">±{geo.accuracyKm} km</span>
                  ) : null}
                </div>
                <MiniMap lat={geo?.lat} lon={geo?.lon} />
                {asn !== undefined && (asn.org !== undefined || asn.asn !== undefined) ? (
                  <div className="asn-panel">
                    <span className="asn-panel__label">{t('indicator.asn')}</span>
                    <span className="asn-panel__org">{asn.org ?? t('indicator.unknown')}</span>
                    <span className="asn-panel__asn">
                      {asn.asn !== undefined ? `AS${asn.asn}` : ''}
                      {asn.countryCode !== undefined ? ` · ${asn.countryCode}` : ''}
                    </span>
                  </div>
                ) : null}
              </div>
            </section>
          ) : null}

          {indicator.related !== undefined && indicator.related.length > 0 ? (
            <section className="detail-block">
              <div className="detail-block__head">
                <span className="detail-label">{t('indicator.related')}</span>
              </div>
              <div className="related-list">
                {indicator.related.map((value) => (
                  <a
                    key={value}
                    className="chip chip--link chip--mono"
                    href={`#/lookup?value=${encodeURIComponent(value)}`}
                  >
                    {truncateMiddle(value, 42)}
                  </a>
                ))}
              </div>
            </section>
          ) : null}
        </aside>
      </div>

      {variant === 'drawer' ? (
        <div className="card__foot">
          <span className="hint">{t('indicator.drawerHint')}</span>
          <a className="card__link" href={`#/lookup?value=${encodeURIComponent(indicator.value)}`}>
            {t('indicator.openPage')} <ExternalIcon size={12} />
          </a>
        </div>
      ) : null}
    </article>
  )
}
