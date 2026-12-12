import { create } from 'zustand'
import type { FeedIndex, Indicator, IocType, Severity, ThreatCategory } from '@/types'
import { ApiError, loadFeedIndex, loadFeedPage } from '@/utils/api'
import {
  EMPTY_FILTERS,
  FEED_GROUPS,
  feedGroup,
  IOC_TYPES,
  type FeedGroupId,
  type FeedSort,
  type IndicatorFilters,
} from '@/utils/indicator'

export type FeedStatus = 'idle' | 'loading' | 'ready' | 'error'

export interface FeedState {
  group: FeedGroupId
  subtype: IocType | ''
  filters: IndicatorFilters
  sort: FeedSort
  status: FeedStatus
  /** True while any page request is in flight, including background scans. */
  busy: boolean
  items: Indicator[]
  indexes: Partial<Record<IocType, FeedIndex>>
  /** Next page to request per type. */
  cursors: Partial<Record<IocType, number>>
  total: number
  error: string | null
  /** Types published in the current dataset; null until metadata resolves. */
  availableTypes: IocType[] | null
  setAvailableTypes: (types: IocType[]) => void
  setGroup: (group: FeedGroupId) => void
  setSubtype: (subtype: IocType | '') => void
  setFilter: (patch: Partial<IndicatorFilters>) => void
  resetFilters: () => void
  setSort: (sort: FeedSort) => void
  applyRoute: (params: FeedRouteParams) => void
  ensureLoaded: () => void
  loadMore: () => void
  retry: () => void
}

export interface FeedRouteParams {
  group: FeedGroupId
  subtype: IocType | ''
  filters: IndicatorFilters
  sort: FeedSort
}

/** Default subtype is "all types in the group"; explicit chips narrow it. */
export function defaultSubtype(_group: FeedGroupId): IocType | '' {
  return ''
}

export function feedTypes(
  state: Pick<FeedState, 'group' | 'subtype' | 'availableTypes'>,
): readonly IocType[] {
  const base = feedGroup(state.group).types
  const available =
    state.availableTypes === null ? base : base.filter((type) => state.availableTypes?.includes(type))
  if (state.subtype !== '' && available.includes(state.subtype)) return [state.subtype]
  return available
}

let fetchToken = 0
let fetching = false

function failedMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.kind === 'http' && error.status === 404) return 'not-found'
    return error.kind
  }
  if (error instanceof DOMException && error.name === 'AbortError') return 'aborted'
  return 'network'
}

export const useFeedStore = create<FeedState>()((set, get) => {
  const runLoad = async (): Promise<void> => {
    if (fetching) return
    fetching = true
    const token = ++fetchToken
    const state = get()
    const types = feedTypes(state)
    set({ status: state.items.length > 0 ? 'ready' : 'loading', busy: true, error: null })
    try {
      // Load any feed indexes we do not have yet.
      const missingIndexes = types.filter((type) => state.indexes[type] === undefined)
      if (missingIndexes.length > 0) {
        const loaded = await Promise.all(
          missingIndexes.map(async (type) => [type, await loadFeedIndex(type)] as const),
        )
        if (token !== fetchToken) return
        const indexes = { ...get().indexes }
        for (const [type, index] of loaded) indexes[type] = index
        set({ indexes })
      }

      const current = get()
      const pages = types
        .map((type) => {
          const index = current.indexes[type]
          const cursor = current.cursors[type] ?? 0
          if (!index || cursor >= index.pages) return null
          return { type, page: cursor, index }
        })
        .filter((entry): entry is { type: IocType; page: number; index: FeedIndex } => entry !== null)

      if (pages.length === 0) {
        if (token !== fetchToken) return
        set({ status: 'ready', busy: false })
        return
      }

      const results = await Promise.all(
        pages.map(async (entry) => ({
          type: entry.type,
          page: entry.page,
          data: await loadFeedPage(entry.type, entry.page),
        })),
      )
      if (token !== fetchToken) return
      const latest = get()
      const cursors = { ...latest.cursors }
      const items = [...latest.items]
      const seen = new Set(items.map((item) => `${item.type}\u0000${item.value}`))
      for (const result of results) {
        cursors[result.type] = result.page + 1
        for (const item of result.data.items) {
          const key = `${item.type}\u0000${item.value}`
          if (seen.has(key)) continue
          seen.add(key)
          items.push(item)
        }
      }
      const indexes = get().indexes
      const total = types.reduce((sum, type) => sum + (indexes[type]?.total ?? 0), 0)
      set({ items, cursors, total, status: 'ready', busy: false })
    } catch (error) {
      if (token !== fetchToken) return
      set({ status: get().items.length > 0 ? 'ready' : 'error', busy: false, error: failedMessage(error) })
    } finally {
      if (token === fetchToken) fetching = false
    }
  }

  const restart = (): void => {
    fetchToken += 1
    fetching = false
    set({ items: [], indexes: {}, cursors: {}, total: 0, status: 'loading', error: null, busy: false })
    void runLoad()
  }

  return {
    group: 'ip',
    subtype: defaultSubtype('ip'),
    filters: { ...EMPTY_FILTERS },
    sort: 'lastSeen',
    status: 'idle',
    busy: false,
    items: [],
    indexes: {},
    cursors: {},
    total: 0,
    error: null,
    availableTypes: null,

    setAvailableTypes: (types) => {
      const current = get()
      const same =
        current.availableTypes !== null &&
        current.availableTypes.length === types.length &&
        current.availableTypes.every((type, index) => type === types[index])
      if (same) return
      const groupTypes = feedGroup(current.group).types
      const availableForGroup = groupTypes.filter((type) => types.includes(type))
      const subtypeStillValid = current.subtype !== '' && availableForGroup.includes(current.subtype)
      set({
        availableTypes: types,
        subtype: current.subtype !== '' && !subtypeStillValid ? '' : current.subtype,
      })
    },

    setGroup: (group) => {
      const current = get()
      if (current.group === group) return
      set({ group, subtype: defaultSubtype(group) })
      restart()
    },
    setSubtype: (subtype) => {
      const current = get()
      if (current.subtype === subtype) return
      set({ subtype })
      restart()
    },
    setFilter: (patch) => {
      set({ filters: { ...get().filters, ...patch } })
    },
    resetFilters: () => {
      set({ filters: { ...EMPTY_FILTERS } })
    },
    setSort: (sort) => {
      set({ sort })
    },
    applyRoute: (params) => {
      const current = get()
      const same =
        current.group === params.group &&
        current.subtype === params.subtype &&
        current.sort === params.sort &&
        current.filters.category === params.filters.category &&
        current.filters.country === params.filters.country &&
        current.filters.source === params.filters.source &&
        current.filters.severity === params.filters.severity &&
        current.filters.activeOnly === params.filters.activeOnly &&
        current.filters.query === params.filters.query
      if (same) {
        if (current.status === 'idle') get().ensureLoaded()
        return
      }
      set({ ...params })
      restart()
    },
    ensureLoaded: () => {
      const state = get()
      if (state.status === 'idle' || (state.items.length === 0 && state.status === 'ready' && state.total === 0)) {
        void runLoad()
      }
    },
    loadMore: () => {
      const state = get()
      if (fetching) return
      if (state.status === 'error') return
      void runLoad()
    },
    retry: () => {
      if (get().items.length === 0) restart()
      else void runLoad()
    },
  }
})

/* -------------------------------------------------------------------------- */
/* Derived helpers                                                            */
/* -------------------------------------------------------------------------- */

export function feedAllLoaded(state: FeedState): boolean {
  const types = feedTypes(state)
  if (types.length === 0) return true
  return types.every((type) => {
    const index = state.indexes[type]
    if (!index) return false
    return (state.cursors[type] ?? 0) >= index.pages
  })
}

export interface FeedFacets {
  categories: Partial<Record<ThreatCategory, number>>
  countries: Record<string, number>
  sources: Record<string, number>
}

/** Aggregate feed indexes into filter facets for the active group. */
export function aggregateFacets(indexes: Partial<Record<IocType, FeedIndex>>, types: readonly IocType[]): FeedFacets {
  const categories: Partial<Record<ThreatCategory, number>> = {}
  const countries: Record<string, number> = {}
  const sources: Record<string, number> = {}
  for (const type of types) {
    const index = indexes[type]
    if (!index) continue
    for (const [category, count] of Object.entries(index.categories)) {
      const key = category as ThreatCategory
      categories[key] = (categories[key] ?? 0) + (count ?? 0)
    }
    for (const [country, count] of Object.entries(index.countries)) {
      countries[country] = (countries[country] ?? 0) + count
    }
    for (const [source, count] of Object.entries(index.sources)) {
      sources[source] = (sources[source] ?? 0) + count
    }
  }
  return { categories, countries, sources }
}

/* -------------------------------------------------------------------------- */
/* URL state                                                                  */
/* -------------------------------------------------------------------------- */

const GROUP_IDS = new Set<string>(FEED_GROUPS.map((group) => group.id))
const IOC_TYPE_SET = new Set<string>(IOC_TYPES)
const SEVERITY_SET = new Set<string>(['critical', 'high', 'medium', 'low', 'info'])
const SORT_SET = new Set<string>(['lastSeen', 'severity', 'confidence'])

export function parseFeedParams(search: string): FeedRouteParams {
  const params = new URLSearchParams(search)
  const groupParam = params.get('group')
  const group = groupParam !== null && GROUP_IDS.has(groupParam) ? (groupParam as FeedGroupId) : 'ip'
  const fallback = feedGroup(group)
  const subtypeParam = params.get('subtype')
  const subtype =
    subtypeParam !== null && IOC_TYPE_SET.has(subtypeParam) && fallback.types.includes(subtypeParam as IocType)
      ? (subtypeParam as IocType)
      : subtypeParam === 'all'
        ? defaultSubtype(group)
        : defaultSubtype(group)
  const category = params.get('category')
  const severity = params.get('severity')
  const sort = params.get('sort')
  return {
    group,
    subtype,
    filters: {
      category: category !== null && category !== '' ? (category as ThreatCategory) : '',
      country: (params.get('country') ?? '').toUpperCase(),
      source: params.get('source') ?? '',
      severity:
        severity !== null && SEVERITY_SET.has(severity) ? (severity as Severity) : '',
      activeOnly: params.get('active') !== '0',
      query: params.get('q') ?? '',
    },
    sort: sort !== null && SORT_SET.has(sort) ? (sort as FeedSort) : 'lastSeen',
  }
}

export function serializeFeedParams(params: FeedRouteParams): string {
  const search = new URLSearchParams()
  if (params.group !== 'ip') search.set('group', params.group)
  const defaultForGroup = defaultSubtype(params.group)
  if (params.subtype !== defaultForGroup) {
    search.set('subtype', params.subtype === '' ? 'all' : params.subtype)
  }
  if (params.filters.category !== '') search.set('category', params.filters.category)
  if (params.filters.country !== '') search.set('country', params.filters.country)
  if (params.filters.source !== '') search.set('source', params.filters.source)
  if (params.filters.severity !== '') search.set('severity', params.filters.severity)
  if (!params.filters.activeOnly) search.set('active', '0')
  if (params.filters.query.trim() !== '') search.set('q', params.filters.query.trim())
  if (params.sort !== 'lastSeen') search.set('sort', params.sort)
  return search.toString()
}

export function feedStateParams(state: FeedState): FeedRouteParams {
  return {
    group: state.group,
    subtype: state.subtype,
    filters: state.filters,
    sort: state.sort,
  }
}

export function sameFeedParams(a: FeedRouteParams, b: FeedRouteParams): boolean {
  return serializeFeedParams(a) === serializeFeedParams(b)
}
