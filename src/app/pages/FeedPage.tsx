import { useEffect, useMemo, useRef, useState } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import type { IocType, Severity, ThreatCategory } from '@/types'
import { useI18n } from '@/i18n'
import { useRoute, replaceUrl } from '@/app/router'
import { useMetaStore } from '@/state/meta'
import {
  aggregateFacets,
  feedAllLoaded,
  feedStateParams,
  feedTypes,
  parseFeedParams,
  serializeFeedParams,
  useFeedStore,
} from '@/state/feed'
import { useUiStore } from '@/state/ui'
import { countryFlag } from '@/utils/format'
import {
  FEED_GROUPS,
  IOC_TYPES,
  feedGroup,
  hasActiveFilters,
  sortIndicators,
  filterIndicators,
} from '@/utils/indicator'
import {
  CategoryChip,
  EmptyState,
  ErrorPanel,
  Flag,
  LoadingPanel,
  SeverityPill,
  Spinner,
  TypeGlyph,
} from '@/components/ui/primitives'
import {
  ArrowRightIcon,
  CloseIcon,
  FilterIcon,
  SearchIcon,
} from '@/components/ui/icons'

const SCAN_TARGET = 120

const GROUP_REPRESENTATIVE: Record<string, IocType> = {
  ip: 'ipv4',
  domain: 'domain',
  url: 'url',
  hash: 'sha256',
  cve: 'cve',
}

function groupCount(
  counts: Partial<Record<IocType, number>> | undefined,
  types: readonly IocType[],
): number {
  if (!counts) return 0
  return types.reduce((sum, type) => sum + (counts[type] ?? 0), 0)
}

export function FeedPage() {
  const { t, locale, formatRelative, formatNumber: formatLocaleNumber } = useI18n()
  const route = useRoute()
  const meta = useMetaStore((state) => state.meta)
  const state = useFeedStore()
  const openDrawer = useUiStore((store) => store.openDrawer)

  const [searchInput, setSearchInput] = useState(state.filters.query)

  useEffect(() => {
    void useMetaStore.getState().load()
  }, [])

  useEffect(() => {
    if (meta === null) return
    const available = IOC_TYPES.filter((type) => (meta.counts.byType[type] ?? 0) > 0)
    useFeedStore.getState().setAvailableTypes(available)
  }, [meta])

  const initialisedFromRoute = useRef(false)

  useEffect(() => {
    const params = parseFeedParams(route.query.toString())
    useFeedStore.getState().applyRoute(params)
    // Seed the search box once from a deep link; later URL writes are silent
    // and must never overwrite what the user is typing.
    if (!initialisedFromRoute.current) {
      initialisedFromRoute.current = true
      setSearchInput(params.filters.query)
    }
  }, [route.raw])


  useEffect(() => {
    const current = useFeedStore.getState()
    const serialized = serializeFeedParams(feedStateParams(current))
    replaceUrl(serialized === '' ? '/feed' : `/feed?${serialized}`)
  }, [state.group, state.subtype, state.filters, state.sort])

  useEffect(() => {
    if (state.filters.query === searchInput) return
    const timer = window.setTimeout(() => {
      useFeedStore.getState().setFilter({ query: searchInput })
    }, 220)
    return () => window.clearTimeout(timer)
  }, [searchInput, state.filters.query])

  const group = feedGroup(state.group)
  const types = feedTypes(state)
  const availableInGroup = group.types.filter(
    (type) => state.availableTypes === null || state.availableTypes.includes(type),
  )
  const facets = useMemo(() => aggregateFacets(state.indexes, types), [state.indexes, types])
  const allLoaded = feedAllLoaded(state)
  const filtered = useMemo(
    () => sortIndicators(filterIndicators(state.items, state.filters), state.sort),
    [state.items, state.filters, state.sort],
  )
  const filtersActive = hasActiveFilters(state.filters)

  const parentRef = useRef<HTMLDivElement | null>(null)
  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 54,
    overscan: 8,
  })

  useEffect(() => {
    virtualizer.scrollToOffset(0)
  }, [state.group, state.subtype, virtualizer])

  useEffect(() => {
    if (!filtersActive) return
    if (state.status === 'error' || state.busy || allLoaded) return
    if (filtered.length >= SCAN_TARGET) return
    void useFeedStore.getState().loadMore()
  }, [filtersActive, state.busy, state.status, allLoaded, filtered.length])

  const onScroll = () => {
    const element = parentRef.current
    if (element === null) return
    if (element.scrollHeight - element.scrollTop - element.clientHeight > 420) return
    if (state.busy || allLoaded) return
    void useFeedStore.getState().loadMore()
  }

  const categoryOptions = useMemo(() => {
    return Object.entries(facets.categories)
      .filter((entry): entry is [ThreatCategory, number] => typeof entry[1] === 'number')
      .sort((a, b) => b[1] - a[1])
  }, [facets])

  const countryOptions = useMemo(() => {
    const names = (() => {
      try {
        return new Intl.DisplayNames([locale], { type: 'region' })
      } catch {
        return null
      }
    })()
    return Object.entries(facets.countries)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 80)
      .map(([code, count]) => ({
        code,
        count,
        name: names?.of(code) ?? code,
      }))
  }, [facets, locale])

  const sourceOptions = useMemo(() => {
    const catalog = meta?.sources ?? []
    const names = new Map(catalog.map((source) => [source.id, source.name]))
    return Object.entries(facets.sources)
      .sort((a, b) => b[1] - a[1])
      .map(([id, count]) => ({ id, count, name: names.get(id) ?? id }))
  }, [facets, meta])

  const resetAll = () => {
    useFeedStore.getState().resetFilters()
    setSearchInput('')
  }

  const setFilter = (patch: Parameters<typeof state.setFilter>[0]) => {
    useFeedStore.getState().setFilter(patch)
  }

  const activeChips: Array<{ key: string; label: string; clear: () => void }> = []
  if (state.filters.category !== '') {
    activeChips.push({
      key: 'category',
      label: t(`category.${state.filters.category}`),
      clear: () => setFilter({ category: '' }),
    })
  }
  if (state.filters.severity !== '') {
    activeChips.push({
      key: 'severity',
      label: t(`severity.${state.filters.severity}`),
      clear: () => setFilter({ severity: '' }),
    })
  }
  if (state.filters.country !== '') {
    activeChips.push({
      key: 'country',
      label: state.filters.country,
      clear: () => setFilter({ country: '' }),
    })
  }
  if (state.filters.source !== '') {
    const source = sourceOptions.find((entry) => entry.id === state.filters.source)
    activeChips.push({
      key: 'source',
      label: source?.name ?? state.filters.source,
      clear: () => setFilter({ source: '' }),
    })
  }
  if (!state.filters.activeOnly) {
    activeChips.push({
      key: 'active',
      label: t('feed.includeInactive'),
      clear: () => setFilter({ activeOnly: true }),
    })
  }
  if (state.filters.query.trim() !== '') {
    activeChips.push({
      key: 'query',
      label: `“${state.filters.query.trim()}”`,
      clear: () => {
        setSearchInput('')
        setFilter({ query: '' })
      },
    })
  }

  const total = state.total
  const showEmpty = state.status === 'ready' && filtered.length === 0
  const initialising = state.status === 'loading' || state.status === 'idle'
  const failed = state.status === 'error' && state.items.length === 0

  return (
    <div className="page container" data-page="feed">
      <header className="page-head feed-head">
        <div className="page-head__main">
          <span className="eyebrow">
            <span className="eyebrow__dot" />
            {t('feed.eyebrow')}
          </span>
          <h1 className="page-title">{t('feed.title')}</h1>
          <p className="page-lede">{t('feed.lede')}</p>
        </div>
        <div className="feed-meta__right">
          <span className="hint">{t('feed.pageSize', { size: meta?.feedPageSize ?? 250 })}</span>
        </div>
      </header>

      <div className="feed-tabs-row">
        <div className="segmented" data-testid="feed-tabs" role="tablist" aria-label={t('feed.typeTabs')}>
          {FEED_GROUPS.map((entry) => {
            const count = groupCount(meta?.counts.byType, entry.types)
            return (
              <button
                key={entry.id}
                type="button"
                role="tab"
                aria-selected={state.group === entry.id}
                className="segmented__item"
                data-testid={`feed-tab-${entry.id}`}
                data-active={state.group === entry.id || undefined}
                onClick={() => useFeedStore.getState().setGroup(entry.id)}
              >
                <TypeGlyph type={GROUP_REPRESENTATIVE[entry.id] ?? 'ipv4'} size={17} bare />
                {t(`feedGroup.${entry.id}`)}
                {count > 0 ? <span className="segmented__count">{formatLocaleNumber(count)}</span> : null}
              </button>
            )
          })}
        </div>

        {availableInGroup.length > 1 ? (
          <div className="segmented segmented--subtle" role="group" aria-label={t('feed.subtype')}>
            <button
              type="button"
              className="segmented__item"
              data-active={state.subtype === '' || undefined}
              onClick={() => useFeedStore.getState().setSubtype('')}
            >
              {t('common.all')}
            </button>
            {availableInGroup.map((type) => (
              <button
                key={type}
                type="button"
                className="segmented__item"
                data-active={state.subtype === type || undefined}
                onClick={() => useFeedStore.getState().setSubtype(type)}
              >
                {t(`type.${type}`)}
              </button>
            ))}
          </div>
        ) : null}
      </div>

      <div className="feed-toolbar">
        <div className="field feed-toolbar__search">
          <SearchIcon size={14} className="field__icon" />
          <input
            type="search"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder={t('feed.searchPlaceholder')}
            aria-label={t('feed.searchPlaceholder')}
            spellCheck={false}
            autoComplete="off"
          />
        </div>
        <div className="feed-toolbar__sep" aria-hidden="true" />
        <label className="select">
          <span className="sr-only">{t('feed.filter.category')}</span>
          <select
            data-testid="feed-filter-category"
            value={state.filters.category}
            onChange={(event) => setFilter({ category: event.target.value as ThreatCategory | '' })}
          >
            <option value="">{t('feed.filter.category')}</option>
            {categoryOptions.map(([category, count]) => (
              <option key={category} value={category}>
                {t(`category.${category}`)} ({formatLocaleNumber(count)})
              </option>
            ))}
          </select>
        </label>
        <label className="select">
          <span className="sr-only">{t('feed.filter.country')}</span>
          <select
            data-testid="feed-filter-country"
            value={state.filters.country}
            onChange={(event) => setFilter({ country: event.target.value })}
          >
            <option value="">{t('feed.filter.country')}</option>
            {countryOptions.map((country) => (
              <option key={country.code} value={country.code}>
                {country.name} ({formatLocaleNumber(country.count)})
              </option>
            ))}
          </select>
        </label>
        <label className="select">
          <span className="sr-only">{t('feed.filter.source')}</span>
          <select
            value={state.filters.source}
            onChange={(event) => setFilter({ source: event.target.value })}
          >
            <option value="">{t('feed.filter.source')}</option>
            {sourceOptions.map((source) => (
              <option key={source.id} value={source.id}>
                {source.name}
              </option>
            ))}
          </select>
        </label>
        <label className="select">
          <span className="sr-only">{t('feed.filter.severity')}</span>
          <select
            value={state.filters.severity}
            onChange={(event) => setFilter({ severity: event.target.value as Severity | '' })}
          >
            <option value="">{t('feed.filter.severity')}</option>
            {(['critical', 'high', 'medium', 'low', 'info'] as const).map((severity) => (
              <option key={severity} value={severity}>
                {t(`severity.${severity}`)}
              </option>
            ))}
          </select>
        </label>
        <label className="toggle">
          <input
            type="checkbox"
            checked={state.filters.activeOnly}
            onChange={(event) => setFilter({ activeOnly: event.target.checked })}
          />
          <span className="toggle__track">
            <span className="toggle__thumb" />
          </span>
          {t('feed.activeOnly')}
        </label>
        <div className="feed-toolbar__end">
          <label className="select">
            <span className="sr-only">{t('feed.sort')}</span>
            <select
              value={state.sort}
              onChange={(event) => useFeedStore.getState().setSort(event.target.value as 'lastSeen' | 'severity' | 'confidence')}
            >
              <option value="lastSeen">{t('feed.sort.lastSeen')}</option>
              <option value="severity">{t('feed.sort.severity')}</option>
              <option value="confidence">{t('feed.sort.confidence')}</option>
            </select>
          </label>
          {filtersActive ? (
            <button type="button" className="btn btn--ghost btn--sm" onClick={resetAll}>
              <CloseIcon size={12} />
              {t('feed.reset')}
            </button>
          ) : null}
        </div>
      </div>

      <div className="feed-meta">
        <span className="feed-meta__count">
          <b>{formatLocaleNumber(filtered.length)}</b> {t('feed.resultsLabel')}
          <span className="muted">
            {' '}
            ·{' '}
            {t('feed.loadedLabel', {
              loaded: formatLocaleNumber(state.items.length),
              total: formatLocaleNumber(total),
            })}
          </span>
        </span>
        <div className="feed-meta__right">
          {state.busy ? (
            <span className="hint" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Spinner size={11} /> {filtersActive ? t('feed.scanning') : t('feed.loadingMore')}
            </span>
          ) : null}
          {allLoaded ? <span className="hint">{t('feed.allLoaded')}</span> : null}
          <div className="feed-active-filters">
            {activeChips.map((chip) => (
              <span key={chip.key} className="filter-chip">
                {chip.label}
                <button
                  type="button"
                  className="filter-chip__x"
                  onClick={chip.clear}
                  aria-label={t('feed.clearFilter', { name: chip.label })}
                >
                  <CloseIcon size={10} />
                </button>
              </span>
            ))}
          </div>
        </div>
      </div>

      <div className="feed-card">
        <div className="feed-table-head" aria-hidden="true">
          <span>{t('table.indicator')}</span>
          <span>{t('table.category')}</span>
          <span>{t('table.severity')}</span>
          <span>{t('table.confidence')}</span>
          <span>{t('table.country')}</span>
          <span>{t('table.lastSeen')}</span>
        </div>

        {initialising ? (
          <LoadingPanel label={t('feed.loading')} />
        ) : failed ? (
          <ErrorPanel
            title={t('feed.errorTitle')}
            text={t(`errors.${state.error ?? 'network'}`)}
            onRetry={() => useFeedStore.getState().retry()}
          />
        ) : showEmpty ? (
          <EmptyState
            icon={<FilterIcon size={18} />}
            title={filtersActive ? t('feed.emptyTitle') : t('feed.emptyAllTitle')}
            text={filtersActive ? t('feed.emptyText') : t('feed.emptyAllText')}
            actions={
              filtersActive ? (
                <button type="button" className="btn btn--secondary btn--sm" onClick={resetAll}>
                  {t('feed.reset')}
                </button>
              ) : null
            }
          />
        ) : (
          <div className="feed-scroll" data-testid="feed-list" ref={parentRef} onScroll={onScroll}>
            <div style={{ height: virtualizer.getTotalSize(), position: 'relative', width: '100%' }}>
              {virtualizer.getVirtualItems().map((virtualRow) => {
                const indicator = filtered[virtualRow.index]
                if (!indicator) return null
                const code = indicator.geo?.countryCode ?? indicator.asn?.countryCode
                return (
                  <div
                    key={`${indicator.type}:${indicator.value}`}
                    data-index={virtualRow.index}
                    ref={virtualizer.measureElement}
                    className="feed-row"
                    data-testid="feed-row"
                    role="button"
                    tabIndex={0}
                    data-status={indicator.status}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      transform: `translateY(${virtualRow.start}px)`,
                    }}
                    onClick={() => openDrawer(indicator)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault()
                        openDrawer(indicator)
                      }
                    }}
                  >
                    <div className="feed-row__value">
                      <TypeGlyph type={indicator.type} size={20} />
                      <div className="feed-row__value-text">
                        <span className="feed-row__value-main">
                          {indicator.defanged ?? indicator.value}
                        </span>
                        <span className="feed-row__value-sub">
                          {t(`type.${indicator.type}`)}
                          {indicator.status !== 'active' ? (
                            <>
                              <span className="dot-sep">·</span>
                              {t(`status.${indicator.status}`)}
                            </>
                          ) : null}
                          {indicator.family !== undefined ? (
                            <>
                              <span className="dot-sep">·</span>
                              {indicator.family}
                            </>
                          ) : null}
                        </span>
                      </div>
                    </div>
                    <div className="feed-row__cats">
                      {indicator.categories.slice(0, 2).map((category) => (
                        <span key={category} className="feed-row__cat">
                          <span className="feed-dot" data-category={category} />
                          {t(`category.${category}`)}
                        </span>
                      ))}
                    </div>
                    <div>
                      <SeverityPill severity={indicator.severity} />
                    </div>
                    <span className="feed-row__num">{indicator.confidence}</span>
                    <span className="feed-row__country">
                      {countryFlag(code) !== '' ? (
                        <>
                          <Flag code={code} />
                          <span>{code}</span>
                        </>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </span>
                    <span className="feed-row__num">{formatRelative(indicator.lastSeen)}</span>
                  </div>
                )
              })}
            </div>
          </div>
        )}

        <div className="feed-footer">
          {!initialising && !failed ? (
            state.busy && state.items.length > 0 ? (
              <>
                <Spinner size={12} /> {filtersActive ? t('feed.scanning') : t('feed.loadingMore')}
              </>
            ) : !allLoaded ? (
              <>
                <button type="button" className="btn btn--ghost btn--sm" onClick={() => useFeedStore.getState().loadMore()}>
                  {t('feed.loadMore')} <ArrowRightIcon size={12} />
                </button>
              </>
            ) : (
              <span>{filtersActive ? t('feed.allScanned') : t('feed.allLoaded')}</span>
            )
          ) : null}
        </div>
      </div>
    </div>
  )
}
