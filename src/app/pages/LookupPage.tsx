import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { useI18n } from '@/i18n'
import { useRoute, navigate } from '@/app/router'
import { useLookupStore } from '@/state/lookup'
import { useMetaStore } from '@/state/meta'
import { loadLookupSamples, SERVICE_LINKS } from '@/utils/api'
import { IOC_TYPES, feedGroup } from '@/utils/indicator'
import { truncateMiddle } from '@/utils/format'
import { IndicatorDetail } from '@/components/indicators/IndicatorDetail'
import { LookupForm } from '@/components/lookup/LookupForm'
import {
  EmptyState,
  ErrorPanel,
  LoadingPanel,
  Spinner,
  TypeGlyph,
} from '@/components/ui/primitives'
import {
  AlertIcon,
  ArrowRightIcon,
  CloseIcon,
  CompassIcon,
  DatabaseIcon,
  SearchIcon,
  ShieldIcon,
} from '@/components/ui/icons'

export function LookupPage() {
  const { t, formatNumber } = useI18n()
  const route = useRoute()
  const routeValue = (route.query.get('value') ?? '').trim()
  const status = useLookupStore((state) => state.status)
  const outcome = useLookupStore((state) => state.outcome)
  const error = useLookupStore((state) => state.error)
  const recent = useLookupStore((state) => state.recent)
  const request = useLookupStore((state) => state.request)
  const reset = useLookupStore((state) => state.reset)
  const clearRecent = useLookupStore((state) => state.clearRecent)
  const meta = useMetaStore((state) => state.meta)
  const [samples, setSamples] = useState<string[]>([])

  useEffect(() => {
    void useMetaStore.getState().load()
  }, [])

  useEffect(() => {
    let active = true
    loadLookupSamples()
      .then((values) => {
        if (active) setSamples(values)
      })
      .catch(() => {
        /* Hints are optional. */
      })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    if (routeValue === '') {
      reset()
      return
    }
    void request(routeValue)
  }, [routeValue, request, reset])

  const group = outcome?.normalized !== null && outcome?.normalized !== undefined
    ? feedGroup(outcome.normalized.type).id
    : null

  const found = outcome?.found ?? null

  const coverage = meta !== null ? (
    <div className="lookup-buckets">
      <span className="lookup-bucket">
        {t('lookup.coverage.indicators')} <b>{formatNumber(meta.counts.indicators)}</b>
      </span>
      <span className="lookup-bucket">
        {t('lookup.coverage.sources')} <b>{formatNumber(meta.sources.length)}</b>
      </span>
      <span className="lookup-bucket">
        {t('lookup.coverage.countries')} <b>{formatNumber(Object.keys(meta.counts.byCountry).length)}</b>
      </span>
      <span className="lookup-bucket">
        {t('lookup.coverage.updated')} <b>{meta.generatedAt.slice(0, 10)}</b>
      </span>
    </div>
  ) : null

  let body: ReactNode
  if (routeValue === '') {
    body = (
      <div className="lookup-empty">
        <div className="lookup-empty__head">
          <h2 className="lookup-empty__title">{t('lookup.idle.title')}</h2>
          <p className="lookup-empty__text">{t('lookup.idle.text')}</p>
        </div>

        {recent.length > 0 ? (
          <div className="lookup-recent">
            <span className="lookup-recent__label">{t('lookup.recent')}</span>
            {recent.map((value) => (
              <button
                key={value}
                type="button"
                className="lookup-recent__item"
                onClick={() => navigate(`/lookup?value=${encodeURIComponent(value)}`)}
                title={value}
              >
                {truncateMiddle(value, 40)}
              </button>
            ))}
            <button type="button" className="icon-btn icon-btn--sm" onClick={clearRecent} aria-label={t('lookup.clearRecent')} title={t('lookup.clearRecent')}>
              <CloseIcon size={12} />
            </button>
          </div>
        ) : null}

        <div className="lookup-empty__grid">
          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <SearchIcon size={13} /> {t('lookup.idle.supportedTitle')}
            </span>
            <div className="inline-list">
              {IOC_TYPES.map((type) => (
                <span key={type} className="chip chip--mono">
                  <TypeGlyph type={type} size={16} bare />
                  {t(`type.${type}`)}
                </span>
              ))}
            </div>
            <p>{t('lookup.idle.supportedText')}</p>
          </div>

          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <CompassIcon size={13} /> {t('lookup.idle.howTitle')}
            </span>
            <ol className="step-list">
              <li className="step">
                <span className="step__num">1</span>
                <span>{t('lookup.idle.howNormalize')}</span>
              </li>
              <li className="step">
                <span className="step__num">2</span>
                <span>{t('lookup.idle.howBucket')}</span>
              </li>
              <li className="step">
                <span className="step__num">3</span>
                <span>{t('lookup.idle.howShard')}</span>
              </li>
            </ol>
          </div>

          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <DatabaseIcon size={13} /> {t('lookup.idle.coverageTitle')}
            </span>
            {coverage}
            <p>{t('lookup.idle.coverageText')}</p>
          </div>

          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <ArrowRightIcon size={13} /> {t('lookup.idle.browseTitle')}
            </span>
            <div className="inline-list">
              <a className="chip chip--link" href="#/feed">
                {t('feedGroup.ip')}
              </a>
              <a className="chip chip--link" href="#/feed?group=domain">
                {t('feedGroup.domain')}
              </a>
              <a className="chip chip--link" href="#/feed?group=url">
                {t('feedGroup.url')}
              </a>
              <a className="chip chip--link" href="#/feed?group=hash">
                {t('feedGroup.hash')}
              </a>
              <a className="chip chip--link" href="#/feed?group=cve">
                {t('feedGroup.cve')}
              </a>
            </div>
            <p>{t('lookup.idle.browseText')}</p>
          </div>
        </div>
      </div>
    )
  } else if (status === 'loading' || status === 'idle') {
    body = <LoadingPanel label={t('lookup.loading')} />
  } else if (status === 'error') {
    body = (
      <ErrorPanel
        title={t('lookup.errorTitle')}
        text={t(`errors.${error ?? 'network'}`)}
        onRetry={() => void request(routeValue)}
      />
    )
  } else if (outcome !== null && outcome.failure !== null) {
    body = (
      <div className="lookup-empty">
        <div className="lookup-empty__head">
          <span className="eyebrow" style={{ color: 'var(--danger)' }}>
            <AlertIcon size={12} />
            {t('lookup.invalid.eyebrow')}
          </span>
          <h2 className="lookup-empty__title">{t('lookup.invalid.title')}</h2>
          <p className="lookup-empty__text">{t(`lookup.error.${outcome.failure.reason}`)}</p>
        </div>
        <div className="lookup-empty__grid">
          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <SearchIcon size={13} /> {t('lookup.idle.supportedTitle')}
            </span>
            <div className="inline-list">
              {IOC_TYPES.map((type) => (
                <span key={type} className="chip chip--mono">
                  {t(`type.${type}`)}
                </span>
              ))}
            </div>
          </div>
          {samples.length > 0 ? (
            <div className="lookup-empty__panel">
              <span className="lookup-empty__panel-title">{t('lookup.tryExamples')}</span>
              <div className="inline-list">
                {samples.map((sample) => (
                  <button
                    key={sample}
                    type="button"
                    className="chip chip--link chip--mono"
                    onClick={() => navigate(`/lookup?value=${encodeURIComponent(sample)}`)}
                  >
                    {sample}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </div>
        <div className="lookup-empty__actions">
          <button type="button" className="btn btn--secondary" onClick={() => navigate('/lookup')}>
            {t('lookup.newSearch')}
          </button>
          <a className="btn btn--ghost" href="#/feed">
            {t('lookup.browseFeed')} <ArrowRightIcon size={13} />
          </a>
        </div>
      </div>
    )
  } else if (outcome !== null && found === null) {
    const normalized = outcome.normalized
    const shardPath =
      normalized !== null && outcome.bucket !== null
        ? `lookup/${normalized.type}/${outcome.bucket}.json`
        : null
    body = (
      <div className="lookup-empty" data-testid="lookup-notfound">
        <div className="lookup-empty__head">
          <span className="eyebrow">
            <span className="eyebrow__dot" />
            {t('lookup.notFound.eyebrow')}
          </span>
          <h2 className="lookup-empty__title">
            {t('lookup.notFound.title')}{' '}
            <span className="mono accent-text" style={{ fontSize: '0.72em', overflowWrap: 'anywhere' }}>
              {normalized?.value ?? routeValue}
            </span>
          </h2>
          <p className="lookup-empty__text">
            {outcome.indexed ? t('lookup.notFound.text') : t('lookup.notIndexed.text')}
          </p>
        </div>

        <div className="lookup-empty__grid">
          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <ShieldIcon size={13} /> {t('lookup.notFound.checkedTitle')}
            </span>
            <div className="kv">
              <div className="kv__row">
                <span className="kv__key">{t('lookup.notFound.canonical')}</span>
                <span className="kv__value mono">{normalized?.value ?? '—'}</span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('lookup.notFound.detectedType')}</span>
                <span className="kv__value">{normalized !== null ? t(`type.${normalized.type}`) : '—'}</span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('lookup.notFound.bucket')}</span>
                <span className="kv__value mono">
                  {outcome.bucket !== null && outcome.bucketCount !== null
                    ? `${outcome.bucket} / ${outcome.bucketCount}`
                    : '—'}
                </span>
              </div>
              <div className="kv__row">
                <span className="kv__key">{t('lookup.notFound.shard')}</span>
                <span className="kv__value mono">
                  {shardPath !== null ? (
                    <a href={SERVICE_LINKS.lookup(normalized?.type ?? 'ipv4', outcome.bucket ?? 0)} target="_blank" rel="noreferrer">
                      {shardPath}
                    </a>
                  ) : (
                    '—'
                  )}
                </span>
              </div>
            </div>
          </div>

          <div className="lookup-empty__panel">
            <span className="lookup-empty__panel-title">
              <AlertIcon size={13} /> {t('lookup.notFound.whyTitle')}
            </span>
            <ul className="note-card__list">
              <li>{t('lookup.notFound.whyExact')}</li>
              <li>{t('lookup.notFound.whyActive')}</li>
              <li>{t('lookup.notFound.whyCoverage')}</li>
              <li>{t('lookup.notFound.whyDefang')}</li>
            </ul>
          </div>

          <div className="lookup-empty__panel" style={{ gridColumn: '1 / -1' }}>
            <span className="lookup-empty__panel-title">
              <DatabaseIcon size={13} /> {t('lookup.notFound.coverageTitle')}
            </span>
            {coverage}
            <p>{t('lookup.notFound.coverageText')}</p>
          </div>
        </div>

        <div className="lookup-empty__actions">
          <a
            className="btn btn--primary"
            href={`#/feed?group=${group ?? 'ip'}${normalized !== null ? `&subtype=${normalized.type}` : ''}`}
          >
            {t('lookup.notFound.browseType')} <ArrowRightIcon size={13} />
          </a>
          <button type="button" className="btn btn--secondary" onClick={() => navigate('/lookup')}>
            {t('lookup.newSearch')}
          </button>
          <a className="btn btn--ghost" href="#/sources">
            {t('lookup.notFound.sources')}
          </a>
        </div>
      </div>
    )
  } else if (found !== null) {
    body = <IndicatorDetail indicator={found} testId="lookup-result" />
  } else {
    body = (
      <EmptyState
        icon={<SearchIcon size={18} />}
        title={t('lookup.idle.title')}
        text={t('lookup.idle.text')}
        actions={
          <button type="button" className="btn btn--secondary" onClick={() => navigate('/lookup')}>
            {t('lookup.newSearch')}
          </button>
        }
      />
    )
  }

  return (
    <div className="page container">
      <div className="lookup-head">
        <div>
          <span className="eyebrow">
            <span className="eyebrow__dot" />
            {t('lookup.eyebrow')}
          </span>
          <h1 className="page-title">{t('lookup.title')}</h1>
          <p className="page-lede">{t('lookup.lede')}</p>
        </div>
        <div className="lookup-search">
          <LookupForm
            key={routeValue}
            variant="page"
            initialValue={routeValue}
            samples={samples}
            submitting={status === 'loading'}
          />
          {status === 'loading' ? (
            <span className="lookup-live-hint">
              <Spinner size={12} /> {t('lookup.resolving')}
            </span>
          ) : null}
        </div>
      </div>
      {body}
    </div>
  )
}
