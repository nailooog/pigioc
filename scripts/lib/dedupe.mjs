/**
 * Cross-source observation merging.
 *
 * The crawler stage emits one observation per (source, feed/article) sighting.
 * This module collapses them into one internal indicator per canonical
 * `type + value`:
 *
 *   - `sources` union, deduplicated by source id + feed/article URL
 *   - per-source first/last seen and max confidence hint
 *   - global firstSeen = min, lastSeen = max, observation count
 *   - categories / tags / CVEs union (sorted, deduplicated)
 *   - family = most frequent non-empty family label
 *   - related values = other indicators observed in the same source record
 *     (same article/feed item), capped and sorted deterministically
 *
 * The output order is deterministic (`TYPE_RANK`, then canonical value) so the
 * same observations always produce byte-identical artifacts.
 */
import { TYPE_RANK } from './canonical.mjs'
import { compareStrings } from './util.mjs'

/**
 * Related-link co-occurrence only makes sense for article/row-sized records.
 * Feed dumps frequently emit thousands of indicators with the same source,
 * feed URL and observation timestamp (one parsed blocklist = one record key);
 * tracking pairwise co-occurrence there would be O(n²) and meaningless, so
 * groups larger than this limit are ignored for related links.
 */
const RELATED_GROUP_LIMIT = 32
/** Upper bound of related candidates kept per merged indicator before sorting. */
const RELATED_CANDIDATE_LIMIT = 32

/**
 * Observation shape consumed by mergeObservations(). `type` and `value` must be
 * canonical already; the builder is responsible for canonicalization.
 * @typedef {object} NormalizedObservation
 * @property {string} type
 * @property {string} value
 * @property {string} sourceId
 * @property {string} [sourceName]
 * @property {string} [sourceCategory]
 * @property {string} [sourceUrl]
 * @property {string} [feedUrl]
 * @property {string} [license]
 * @property {string} [attribution]
 * @property {string} [observedAt]
 * @property {string} [firstSeen]
 * @property {string} [lastSeen]
 * @property {string[]} [tags]
 * @property {string[]} [categories]
 * @property {string} [family]
 * @property {string[]} [cves]
 * @property {string} [context]
 * @property {number} [confidenceHint]
 * @property {boolean} [structured] structured feed vs article extraction
 */

/** Stable key identifying the source+feed provenance entry. */
export function sourceEntryKey(observation) {
  return `${observation.sourceId}\u0000${observation.feedUrl ?? ''}`
}

/** Stable key identifying one crawler record (article/feed row). */
export function observationRecordKey(observation) {
  return `${observation.sourceId}\u0000${observation.feedUrl ?? ''}\u0000${observation.observedAt ?? ''}`
}

function minDate(a, b) {
  if (!a) return b
  if (!b) return a
  return a <= b ? a : b
}

function maxDate(a, b) {
  if (!a) return b
  if (!b) return a
  return a >= b ? a : b
}

function uniqueSorted(values) {
  return [...new Set(values.filter((value) => typeof value === 'string' && value !== ''))].sort(compareStrings)
}

/**
 * Merge normalized observations.
 *
 * @param {NormalizedObservation[]} observations
 * @param {{maxRelated?: number, relatedTypes?: string[]}} [options]
 * @returns {Array<object>} merged indicator drafts in deterministic order
 */
export function mergeObservations(observations, options = {}) {
  const maxRelated = options.maxRelated ?? 8
  const relatedTypes = new Set(options.relatedTypes ?? Object.keys(TYPE_RANK))

  // Group observations by crawler record so related-link co-occurrence can be
  // derived before per-indicator aggregation. Values are capped and oversized
  // groups are flagged so blocklist-style records stay O(n).
  /** @type {Map<string, {values: Set<string>, tooLarge: boolean}>} */
  const records = new Map()
  for (const observation of observations) {
    if (!observation || typeof observation.value !== 'string') continue
    const key = observationRecordKey(observation)
    let group = records.get(key)
    if (!group) {
      group = { values: new Set(), tooLarge: false }
      records.set(key, group)
    }
    if (!group.tooLarge) {
      if (group.values.size < RELATED_GROUP_LIMIT) group.values.add(observation.value)
      else if (!group.values.has(observation.value)) group.tooLarge = true
    }
  }

  /** @type {Map<string, object>} */
  const merged = new Map()
  for (const observation of observations) {
    const key = `${observation.type}\u0000${observation.value}`
    let entry = merged.get(key)
    if (!entry) {
      entry = {
        type: observation.type,
        value: observation.value,
        sources: new Map(),
        observations: 0,
        firstSeen: null,
        lastSeen: null,
        categories: [],
        tags: [],
        cves: [],
        familyCounts: new Map(),
        contexts: [],
        relatedSet: new Set(),
        confidenceHintMax: 0,
        structuredCount: 0,
        articleCount: 0,
        allowlisted: false,
      }
      merged.set(key, entry)
    }

    entry.observations += 1
    const observed = observation.observedAt ?? null
    const first = observation.firstSeen ?? observed
    const last = observation.lastSeen ?? observed
    entry.firstSeen = minDate(entry.firstSeen, first)
    entry.lastSeen = maxDate(entry.lastSeen, last)

    if (Array.isArray(observation.categories)) {
      for (const category of observation.categories) {
        if (typeof category === 'string' && category) entry.categories.push(category)
      }
    }
    if (Array.isArray(observation.tags)) {
      for (const tag of observation.tags) {
        if (typeof tag === 'string' && tag) entry.tags.push(tag)
      }
    }
    if (Array.isArray(observation.cves)) {
      for (const cve of observation.cves) if (typeof cve === 'string' && cve) entry.cves.push(cve)
    }
    if (observation.family) {
      entry.familyCounts.set(observation.family, (entry.familyCounts.get(observation.family) ?? 0) + 1)
    }
    if (observation.context) {
      const context = String(observation.context).slice(0, 300).trim()
      if (context && !entry.contexts.includes(context) && entry.contexts.length < 3) {
        entry.contexts.push(context)
      }
    }
    if (Number.isFinite(observation.confidenceHint)) {
      entry.confidenceHintMax = Math.max(entry.confidenceHintMax, observation.confidenceHint)
    }
    if (observation.structured) entry.structuredCount += 1
    else entry.articleCount += 1
    if (observation.allowlisted) entry.allowlisted = true

    const sourceKey = sourceEntryKey(observation)
    let source = entry.sources.get(sourceKey)
    if (!source) {
      source = {
        id: observation.sourceId,
        name: observation.sourceName,
        category: observation.sourceCategory,
        url: observation.sourceUrl,
        feedUrl: observation.feedUrl,
        license: observation.license,
        attribution: observation.attribution,
        firstSeen: first,
        lastSeen: last,
        confidence: observation.confidenceHint,
      }
      entry.sources.set(sourceKey, source)
    } else {
      source.firstSeen = minDate(source.firstSeen, first)
      source.lastSeen = maxDate(source.lastSeen, last)
      if (Number.isFinite(observation.confidenceHint)) {
        source.confidence = Math.max(source.confidence ?? 0, observation.confidenceHint)
      }
      if (!source.license && observation.license) source.license = observation.license
      if (!source.attribution && observation.attribution) source.attribution = observation.attribution
    }

    // Related-link co-occurrence: other indicators from the same record.
    const record = records.get(observationRecordKey(observation))
    if (record && !record.tooLarge && relatedTypes.has(observation.type)) {
      for (const otherValue of record.values) {
        if (otherValue === observation.value) continue
        entry.relatedSet.add(otherValue)
        if (entry.relatedSet.size >= RELATED_CANDIDATE_LIMIT) break
      }
    }
  }

  const output = []
  for (const entry of merged.values()) {
    const sources = [...entry.sources.values()]
      .map((source) => {
        const clean = {}
        for (const field of [
          'id',
          'name',
          'category',
          'url',
          'feedUrl',
          'firstSeen',
          'lastSeen',
          'confidence',
          'license',
          'attribution',
        ]) {
          if (source[field] !== undefined && source[field] !== null && source[field] !== '') {
            clean[field] = source[field]
          }
        }
        return clean
      })
      .sort((a, b) => {
        if (a.id !== b.id) return compareStrings(a.id, b.id)
        return compareStrings(a.feedUrl ?? '', b.feedUrl ?? '')
      })

    const family = [...entry.familyCounts.entries()]
      .sort((a, b) => (b[1] - a[1]) || compareStrings(a[0], b[0]))
      .map(([name]) => name)[0]

    const related = [...entry.relatedSet]
      .filter((value) => value !== entry.value)
      .sort(compareStrings)
      .slice(0, maxRelated)

    output.push({
      type: entry.type,
      value: entry.value,
      sources,
      sourceCount: sources.length,
      sourceCategories: uniqueSorted(sources.map((source) => source.category ?? '')),
      observations: entry.observations,
      firstSeen: entry.firstSeen,
      lastSeen: entry.lastSeen,
      categories: uniqueSorted(entry.categories),
      tags: uniqueSorted(entry.tags),
      cves: uniqueSorted(entry.cves),
      family,
      contexts: entry.contexts,
      related,
      confidenceHintMax: entry.confidenceHintMax,
      extraction: entry.structuredCount > 0 ? 'structured' : 'article',
      allowlisted: entry.allowlisted,
      description: null,
    })
  }

  return output.sort((a, b) => {
    const rankA = TYPE_RANK[a.type] ?? 99
    const rankB = TYPE_RANK[b.type] ?? 99
    if (rankA !== rankB) return rankA - rankB
    return compareStrings(a.value, b.value)
  })
}

/**
 * Merge duplicate source entries in a source catalog snapshot (sources.json can
 * contain the same id twice after partial runs).
 * @param {Array<object>} catalog
 * @returns {Map<string, object>}
 */
export function indexSourceCatalog(catalog) {
  const map = new Map()
  if (!Array.isArray(catalog)) return map
  for (const entry of catalog) {
    if (!entry || typeof entry.id !== 'string') continue
    map.set(entry.id, entry)
  }
  return map
}
