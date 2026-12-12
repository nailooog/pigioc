/**
 * Threat classification: map crawler metadata (tags, source categories,
 * context snippets, family labels) to the frozen `ThreatCategory`, `Severity`
 * and family fields.
 *
 * Rules live in `scripts/data/classification-rules.mjs` (data-driven, reviewed
 * like configuration). Precedence is documented in docs/METHODOLOGY.md:
 *
 *   1. source-specific override categories/severity/family
 *   2. keyword inference over tags + context + family + categories
 *   3. generic fallback (`suspicious` when the source supplied any threat
 *      signal, `other` for bare lists)
 */
import { DEFAULT_CLASSIFICATION_RULES } from '../data/classification-rules.mjs'

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

const ASCII_RE = /^[\x00-\x7f]+$/

/** Pre-compile keyword matchers once per rules bundle. */
const matcherCache = new WeakMap()

function compileRules(rules) {
  let compiled = matcherCache.get(rules)
  if (compiled) return compiled
  compiled = rules.keywordRules.map((rule) => ({
    category: rule.category,
    weight: rule.weight ?? 1,
    matchers: rule.keywords.map((keyword) => {
      if (ASCII_RE.test(keyword)) {
        return { keyword, regex: new RegExp(`(?:^|[^a-z0-9])${escapeRegExp(keyword)}(?:[^a-z0-9]|$)`, 'i') }
      }
      return { keyword, regex: new RegExp(escapeRegExp(keyword), 'i') }
    }),
  }))
  matcherCache.set(rules, compiled)
  return compiled
}

function severityRank(severity, rules) {
  const index = rules.severityOrder.indexOf(severity)
  return index === -1 ? rules.severityOrder.length : index
}

function escalate(severity, steps, rules) {
  const index = severityRank(severity, rules)
  if (index === -1) return severity
  const next = Math.max(0, index - steps)
  return rules.severityOrder[next]
}

function worse(a, b, rules) {
  return severityRank(a, rules) <= severityRank(b, rules) ? a : b
}

/**
 * Build the search text for keyword matching from merged evidence.
 * @param {object} evidence
 */
export function classificationText(evidence) {
  const parts = []
  if (evidence.family) parts.push(evidence.family)
  if (Array.isArray(evidence.tags)) parts.push(...evidence.tags)
  if (Array.isArray(evidence.categories)) parts.push(...evidence.categories)
  if (Array.isArray(evidence.contexts)) parts.push(...evidence.contexts)
  if (Array.isArray(evidence.cves)) parts.push(...evidence.cves)
  return parts.filter(Boolean).join(' \n ').toLowerCase()
}

/**
 * Detect an explicit benign / false-positive signal.
 * @param {{tags?: string[], contexts?: string[]}} evidence
 * @param {object} [rules]
 * @returns {{whitelisted: boolean, reason?: string}}
 */
export function detectWhitelistSignal(evidence, rules = DEFAULT_CLASSIFICATION_RULES) {
  const tags = (evidence.tags ?? []).map((tag) => String(tag).toLowerCase().trim())
  for (const tag of tags) {
    if (rules.whitelistTags.has(tag)) return { whitelisted: true, reason: `tag:${tag}` }
  }
  const context = (evidence.contexts ?? []).join(' ')
  for (const pattern of rules.whitelistPatterns) {
    if (pattern.test(context)) return { whitelisted: true, reason: 'context:false-positive' }
  }
  return { whitelisted: false }
}

/**
 * Classify one merged indicator.
 *
 * @param {object} evidence merged observation evidence:
 *   `{type, value, tags, categories, contexts, family, cves, sourceId, sourceCategories}`
 * @param {{rules?: object}} [options]
 * @returns {{categories: string[], severity: string, family: string|null, tags: string[],
 *   strongEvidence: boolean, whitelistSignal: boolean, matchedKeywords: string[]}}
 */
export function classify(evidence, options = {}) {
  const rules = options.rules ?? DEFAULT_CLASSIFICATION_RULES
  const compiled = compileRules(rules)
  const text = classificationText(evidence)

  const scores = new Map()
  const matchedKeywords = []
  for (const rule of compiled) {
    let score = 0
    for (const matcher of rule.matchers) {
      if (matcher.regex.test(text)) {
        score += rule.weight
        matchedKeywords.push(matcher.keyword)
      }
    }
    if (score > 0) scores.set(rule.category, score)
  }

  const inferred = [...scores.entries()]
    .sort((a, b) => {
      if (b[1] !== a[1]) return b[1] - a[1]
      return rules.categoryOrder.indexOf(a[0]) - rules.categoryOrder.indexOf(b[0])
    })
    .map(([category]) => category)

  const override = rules.sourceOverrides[evidence.sourceId] ?? null
  const sourceCategory = evidence.sourceCategories?.[0] ?? null
  const contextTags = new Set((evidence.tags ?? []).map((tag) => String(tag).toLowerCase()))
  const hasSignal =
    Boolean(evidence.family) ||
    contextTags.size > 0 ||
    (evidence.contexts ?? []).length > 0 ||
    (evidence.categories ?? []).length > 0

  let categories = []
  if (override?.categories?.length) {
    categories.push(...override.categories)
  }
  for (const category of inferred) {
    if (!categories.includes(category) && categories.length < 4) categories.push(category)
  }
  if (categories.length === 0) {
    const fallback =
      override?.fallbackCategory ??
      (hasSignal ? 'suspicious' : rules.sourceCategoryFallback[sourceCategory] ?? 'other')
    categories = [fallback]
  }
  // Keep the canonical order for inference-only results (override goes first).
  if (!override?.categories?.length) {
    categories.sort((a, b) => rules.categoryOrder.indexOf(a) - rules.categoryOrder.indexOf(b))
  }
  categories = categories.slice(0, 4)

  // Severity: worst category, one-step escalate on strong context, override floor.
  let severity = 'info'
  for (const category of categories) {
    const base = rules.severityByCategory[category] ?? 'info'
    severity = worse(severity, base, rules)
  }
  for (const pattern of rules.severityBoostPatterns) {
    if (pattern.test(text)) {
      severity = escalate(severity, 1, rules)
      break
    }
  }
  if (override?.severity) severity = worse(severity, override.severity, rules)

  // Family: explicit observation label wins, else known-name pattern.
  let family = evidence.family ?? null
  if (!family) {
    for (const entry of rules.familyPatterns) {
      for (const pattern of entry.patterns) {
        if (text.includes(pattern.toLowerCase())) {
          family = entry.family
          break
        }
      }
      if (family) break
    }
  }
  if (!family && override?.family) family = override.family

  const tags = new Set(contextTags)
  for (const tag of override?.tags ?? []) tags.add(String(tag).toLowerCase())

  const strongEvidence =
    categories.some((category) => rules.strongEvidenceCategories.has(category)) ||
    [...tags].some((tag) => rules.strongEvidenceTags.has(tag))

  const whitelist = detectWhitelistSignal(evidence, rules)

  return {
    categories,
    severity,
    family,
    tags: [...tags].sort(),
    strongEvidence,
    whitelistSignal: whitelist.whitelisted,
    matchedKeywords: [...new Set(matchedKeywords)],
  }
}

/**
 * Convenience helper: the categories that count as "specific" for quality.
 * @param {string[]} categories
 * @param {object} [rules]
 */
export function isSpecificCategory(categories, rules = DEFAULT_CLASSIFICATION_RULES) {
  return (categories ?? []).some((category) => rules.specificCategories.has(category))
}
