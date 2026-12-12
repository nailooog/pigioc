/**
 * Confidence, quality and lifecycle-status scoring.
 *
 * Confidence (0-100) answers "how much do we trust this indicator is real and
 * malicious"; quality (0-100) answers "how useful is this record for an analyst
 * and for the static API". Both formulas are deterministic, documented in
 * docs/METHODOLOGY.md and tuned by `scripts/data/source-reliability.mjs`.
 *
 * Status is derived from per-type TTLs (`active`/`expired`) or from an explicit
 * source-provided false-positive/whitelist signal (`whitelisted`).
 */
import { daysBetween, clamp, round } from './util.mjs'
import {
  CATEGORY_RELIABILITY,
  DEFAULT_SCORING_CONFIG,
  SCORE_DEFAULTS,
  SOURCE_RELIABILITY,
  STRUCTURED_FORMATS,
} from '../data/source-reliability.mjs'
import { detectWhitelistSignal, isSpecificCategory } from './classify.mjs'
import { DEFAULT_CLASSIFICATION_RULES } from '../data/classification-rules.mjs'

/** Per-type time-to-live (days) before an indicator becomes `expired`. */
export const TTL_DAYS = SCORE_DEFAULTS.ttlDays

/** Corroboration bonus: additional independent sources -> confidence points. */
const CORROBORATION_BONUS = { 1: 0, 2: 9, 3: 14, 4: 18, 5: 20 }

/** Validation-strength component of the quality score, by type. */
const VALIDATION_STRENGTH = {
  cve: 25,
  sha256: 22,
  md5: 16,
  sha1: 18,
  ipv4: 15,
  ipv6: 15,
  domain: 15,
  url: 15,
  cidr: 12,
}

const SEVERITY_QUALITY = { critical: 10, high: 8, medium: 6, low: 3, info: 1 }

function weightFor(source, config) {
  if (source && Number.isFinite(source.reliability)) return clamp(source.reliability, 0, 100)
  if (source?.id && Number.isFinite(config.sourceReliability[source.id])) {
    return clamp(config.sourceReliability[source.id], 0, 100)
  }
  if (source?.category && Number.isFinite(config.categoryReliability[source.category])) {
    return clamp(config.categoryReliability[source.category], 0, 100)
  }
  return 50
}

function recencyBonus(now, lastSeen) {
  if (!lastSeen) return -15
  const date = lastSeen instanceof Date ? lastSeen : new Date(lastSeen)
  if (!Number.isFinite(date.getTime())) return -15
  const days = daysBetween(now, date)
  if (days <= 7) return 6
  if (days <= 30) return 3
  if (days <= 90) return 0
  if (days <= 365) return -8
  return -15
}

function recencyQuality(now, lastSeen) {
  if (!lastSeen) return 0
  const date = lastSeen instanceof Date ? lastSeen : new Date(lastSeen)
  if (!Number.isFinite(date.getTime())) return 0
  const days = daysBetween(now, date)
  if (days <= 7) return 10
  if (days <= 30) return 7
  if (days <= 90) return 4
  if (days <= 365) return 1
  return 0
}

/**
 * Compute the confidence score (0-100) for a merged indicator.
 *
 * Base = weighted mean of per-source reliability blended with the crawler's
 * per-source confidence hint. Bonuses: corroborating independent sources,
 * structured feed vs article extraction, recency of the last sighting.
 *
 * @param {object} evidence merged indicator with `sources`, `lastSeen`, `extraction`
 * @param {{now: Date, config?: object}} context
 * @returns {number}
 */
export function computeConfidence(evidence, context) {
  const config = { ...DEFAULT_SCORING_CONFIG, ...(context.config ?? {}) }
  const now = context.now instanceof Date ? context.now : new Date(context.now ?? Date.now())
  const sources = evidence.sources ?? []
  if (sources.length === 0) return 0

  const sourceScores = []
  for (const source of sources) {
    const weight = weightFor(source, config)
    const hint = Number.isFinite(source.confidence) ? clamp(source.confidence, 0, 100) : 50
    sourceScores.push(0.75 * weight + 0.25 * hint)
  }
  const base = sourceScores.reduce((sum, value) => sum + value, 0) / sourceScores.length

  const corroboration = CORROBORATION_BONUS[Math.min(sources.length, 5)] ?? 20
  const structuredBonus = evidence.extraction === 'structured' ? 5 : -6
  const recency = recencyBonus(now, evidence.lastSeen)

  return clamp(round(0.7 * base + corroboration + structuredBonus + recency), 0, 100)
}

/**
 * Compute the quality score (0-100).
 *
 * Components: type validation strength, confidence (30 % weight), corroboration,
 * category specificity, severity, recency and geo/ASN presence.
 *
 * @param {object} evidence merged indicator augmented with
 *   `{confidence, severity, categories, geo, asn, sources, lastSeen, type}`
 * @param {{now: Date, config?: object}} context
 * @returns {number}
 */
export function computeQuality(evidence, context) {
  const now = context.now instanceof Date ? context.now : new Date(context.now ?? Date.now())
  const config = { ...DEFAULT_SCORING_CONFIG, ...(context.config ?? {}) }
  const sources = evidence.sources ?? []
  const confidence = Number.isFinite(evidence.confidence)
    ? clamp(evidence.confidence, 0, 100)
    : computeConfidence(evidence, { now, config })

  const validation = VALIDATION_STRENGTH[evidence.type] ?? 10
  const confidenceComponent = confidence * 0.3
  const corroboration = Math.min(15, Math.max(0, (sources.length - 1) * 5 + (sources.length >= 2 ? 2 : 0)))
  const specific = isSpecificCategory(evidence.categories, config.classificationRules ?? DEFAULT_CLASSIFICATION_RULES)
  const specificity = specific ? (evidence.categories.length >= 2 ? 8 : 5) : 0
  const severity = SEVERITY_QUALITY[evidence.severity] ?? 1
  const geoComponent = evidence.geo ? (evidence.type === 'ipv4' || evidence.type === 'ipv6' ? 8 : 4) : 0
  const recency = recencyQuality(now, evidence.lastSeen)

  const total = validation + confidenceComponent + corroboration + specificity + severity + geoComponent + recency
  return clamp(round(total), 0, 100)
}

/**
 * Compute the lifecycle status.
 *
 * - `whitelisted` when the source explicitly marked the entry benign/false
 *   positive (excluded from public feeds/lookup by the builder)
 * - `expired` when lastSeen (fallback firstSeen) is older than the type TTL
 * - `active` otherwise
 *
 * @param {object} evidence merged indicator with `type`, `lastSeen`, `firstSeen`,
 *   optional `tags`, `contexts`
 * @param {{now: Date, ttlDays?: Record<string, number>}} context
 * @returns {'active'|'expired'|'whitelisted'}
 */
export function computeStatus(evidence, context) {
  const now = context.now instanceof Date ? context.now : new Date(context.now ?? Date.now())
  const ttlDays = context.ttlDays ?? TTL_DAYS
  const whitelist = detectWhitelistSignal(
    { tags: evidence.tags, contexts: evidence.contexts },
    context.classificationRules ?? DEFAULT_CLASSIFICATION_RULES,
  )
  if (whitelist.whitelisted) return 'whitelisted'

  const reference = evidence.lastSeen ?? evidence.firstSeen
  if (!reference) return 'expired'
  const date = reference instanceof Date ? reference : new Date(reference)
  if (!Number.isFinite(date.getTime())) return 'expired'
  const ttl = Number.isFinite(ttlDays[evidence.type]) ? ttlDays[evidence.type] : 30
  return daysBetween(now, date) <= ttl ? 'active' : 'expired'
}

/**
 * Compute confidence + quality + status in one call.
 * @param {object} evidence merged indicator (mutated copies are returned)
 * @param {{now: Date, config?: object, ttlDays?: Record<string, number>}} context
 * @returns {{confidence: number, quality: number, status: 'active'|'expired'|'whitelisted'}}
 */
export function scoreIndicator(evidence, context) {
  const confidence = computeConfidence(evidence, context)
  const withConfidence = { ...evidence, confidence }
  const quality = computeQuality(withConfidence, context)
  const status = computeStatus(evidence, context)
  return { confidence, quality, status }
}
