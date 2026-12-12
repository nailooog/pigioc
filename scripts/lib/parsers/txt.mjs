/**
 * `txt` format parser — line-oriented IOC blocklists.
 *
 * Handles the shapes seen in the wild:
 *  - bare values, one per line (`1.2.3.4`, `https://…`, `evil[.]com`),
 *  - inline comments (`1.2.3.4 # SSH brute force`, `1.2.3.4 ; scanner`),
 *  - column-ish rows (`value,meta` / `value<TAB>meta`) with the documented
 *    `delimiter` / `valueColumn` / `tagsColumn` options,
 *  - defanged and multi-type lines, which fall back to bulk extraction,
 *  - header/comment blocks (`#`, `;`, `//`) and `START`/`END` sentinels.
 */

import {
  THREAT_CATEGORIES,
  classifyContext,
  detectType,
  normalizeValue,
  parseCell,
  truncateContext,
} from '../extract.mjs'
import { ParseError, getPrimaryText } from './common.mjs'

export const meta = { needsPrimary: true, label: 'txt' }

const COMMENT_PREFIXES = ['#', ';', '//']
const MAX_LINES = 250_000
const SENTINELS = new Set(['start', 'end', 'begin', 'stop'])

/** Strip a trailing inline comment (` # …`, ` ; …`, ` // …`) and return both parts. */
export function splitInlineComment(line) {
  // Walk the line looking for a comment marker that starts a token. This
  // avoids treating the `//` inside `https://…` as a comment and keeps
  // semicolon-separated formats such as `1.2.3.4 ; scanner` working.
  for (let index = 0; index < line.length; index += 1) {
    const previous = index === 0 ? ' ' : line[index]
    const startsToken = index === 0 || /\s/.test(line[index - 1] ?? '')
    if (!startsToken) continue
    if (line[index] === '#' || line[index] === ';') {
      return { value: line.slice(0, index).trim(), comment: line.slice(index + 1).trim() }
    }
    if (line[index] === '/' && line[index + 1] === '/') {
      return { value: line.slice(0, index).trim(), comment: line.slice(index + 2).trim() }
    }
    void previous
  }
  return { value: line.trim(), comment: '' }
}

/** Build a raw record from a normalized indicator plus contextual metadata. */
function buildRecord(normalized, rawValue, contextText, sourceTags) {
  const classification = classifyContext(contextText, { sourceTags })
  const categories = new Set(classification.categories)
  for (const tag of sourceTags ?? []) {
    if (THREAT_CATEGORIES.has(tag)) categories.add(tag)
  }
  return {
    value: rawValue,
    type: normalized.type,
    tags: classification.tags,
    categories: [...categories],
    family: classification.family,
    cves: classification.cves,
    context: truncateContext(contextText, 300),
  }
}

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const text = getPrimaryText(ctx)
  const options = ctx.options ?? {}
  const source = ctx.source ?? {}
  const sourceTags = source.tags ?? []
  const skipLines = Number(options.skipLines ?? 0)
  const delimiter = options.delimiter ?? null
  const valueColumn = options.valueColumn ?? 0
  const tagsColumn = options.tagsColumn ?? null
  const lines = text.replace(/^\ufeff/, '').split(/\r?\n/)
  const records = []
  let skipped = 0
  let malformed = 0

  for (let index = 0; index < lines.length; index += 1) {
    if (index < skipLines) continue
    const line = lines[index].trim()
    if (line.length === 0) continue
    if (COMMENT_PREFIXES.some((prefix) => line.startsWith(prefix))) continue
    if (SENTINELS.has(line.toLowerCase())) continue
    if (index > MAX_LINES) {
      ctx.warn?.('txt.line_cap', { cap: MAX_LINES })
      break
    }

    let valueCell = line
    let contextText = ''
    let extraTags = []

    if (delimiter) {
      const columns = line.split(delimiter).map((column) => column.trim())
      valueCell = columns[Number(valueColumn)] ?? ''
      const tagsCell = tagsColumn === null ? null : columns[Number(tagsColumn)]
      if (typeof tagsCell === 'string') extraTags = tagsCell.split(/[,;|]+/).map((tag) => tag.trim()).filter(Boolean)
      contextText = columns.filter((_, columnIndex) => columnIndex !== Number(valueColumn) && columnIndex !== Number(tagsColumn)).join(' ')
    } else {
      const split = splitInlineComment(line)
      valueCell = split.value
      contextText = split.comment
      // Split off a leading value from "value meta" rows.
      const tokens = valueCell.split(/\s+/)
      if (tokens.length > 1) {
        const candidate = tokens[0]
        const normalizedCandidate = parseCell(candidate, { allowBenign: false })
        const rest = tokens.slice(1).join(' ')
        if (normalizedCandidate) {
          valueCell = candidate
          contextText = rest || contextText
        }
      }
    }

    if (valueCell.length === 0) continue
    let normalized = parseCell(valueCell, { allowBenign: false })
    if (!normalized && /[,;|]/.test(valueCell)) {
      // Multi-value row without a declared delimiter, e.g. "1.2.3.4,5.6.7.8".
      normalized = null
    }
    if (normalized) {
      const base = buildRecord(normalized, valueCell, contextText, sourceTags)
      if (extraTags.length > 0) base.tags = [...new Set([...base.tags, ...extraTags])]
      records.push(base)
      continue
    }

    // Fallback: the line may be defanged or contain several indicators.
    const extracted = ctx.extractLine(valueCell)
    if (extracted.length > 0) {
      for (const indicator of extracted) {
        const base = buildRecord(indicator.type ? indicator : { ...indicator, type: indicator.type ?? detectType(indicator.value) }, indicator.raw ?? indicator.value, contextText || valueCell, sourceTags)
        if (extraTags.length > 0) base.tags = [...new Set([...base.tags, ...extraTags])]
        records.push(base)
      }
    } else {
      malformed += 1
      skipped += 1
    }
  }

  if (records.length === 0 && malformed > 0) {
    throw new ParseError(`no indicators found in ${malformed} non-empty lines (malformed feed?)`, {
      url: ctx.primary?.finalUrl ?? ctx.source?.url,
    })
  }
  if (skipped > 0) {
    // Bogon ranges and retired entries are legitimately skipped; only warn
    // when the feed looks structurally different from what we expect.
    const ratio = skipped / Math.max(1, skipped + records.length)
    if (ratio > 0.25) ctx.warn?.('txt.skipped_lines', { skipped, parsed: records.length })
    else ctx.logger?.debug?.('txt.skipped_lines', { skipped, parsed: records.length })
  }
  ctx.logger?.debug?.('txt.parsed', { records: records.length, skipped })
  return records
}

/** Export for tests: normalize a single txt line without building a context. */
export function parseTxtLine(line) {
  const trimmed = String(line ?? '').trim()
  if (trimmed.length === 0) return null
  const cell = splitInlineComment(trimmed).value.split(/\s+/)[0]
  return normalizeValue(cell)
}
