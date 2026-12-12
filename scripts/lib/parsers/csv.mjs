/**
 * `csv` format parser.
 *
 * Supports RFC-4180 style quoting, automatic delimiter sniffing, explicit
 * column mappings, header detection (including commented-out header rows such
 * as the abuse.ch SSLBL export) and headerless positional inference.
 */

import { classifyContext, toIsoDate, toList, truncateContext } from '../extract.mjs'
import {
  buildRecord,
  clampConfidence,
  mapCategoryText,
  mapTypeHint,
} from './fields.mjs'
import { ParseError, getPrimaryText } from './common.mjs'

export const meta = { needsPrimary: true, label: 'csv' }

const DELIMITERS = [',', ';', '\t', '|']
const MAX_ROWS = 250_000
const MAX_COLUMNS = 64

/**
 * Tokenize CSV text into rows of fields.
 *
 * @param {string} text
 * @param {string} delimiter
 * @returns {string[][]}
 */
export function tokenizeCsv(text, delimiter = ',') {
  const rows = []
  let row = []
  let field = ''
  let inQuotes = false
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]
    if (inQuotes) {
      if (char === '"') {
        if (text[index + 1] === '"') {
          field += '"'
          index += 1
        } else {
          inQuotes = false
        }
      } else {
        field += char
      }
      continue
    }
    if (char === '"' && field.trim().length === 0) {
      inQuotes = true
      field = ''
      continue
    }
    if (char === delimiter) {
      row.push(field)
      field = ''
      continue
    }
    if (char === '\n' || char === '\r') {
      if (char === '\r' && text[index + 1] === '\n') index += 1
      row.push(field)
      // Ignore completely empty trailing rows.
      if (row.length > 1 || row[0].trim().length > 0) rows.push(row)
      row = []
      field = ''
      continue
    }
    field += char
  }
  row.push(field)
  if (row.length > 1 || row[0].trim().length > 0) rows.push(row)
  // Bound absurdly wide rows to protect the parser and downstream consumers.
  return rows.map((fields) => (fields.length > MAX_COLUMNS ? fields.slice(0, MAX_COLUMNS) : fields))
}

/**
 * Sniff the delimiter used by a CSV payload.
 * @param {string[]} lines
 * @returns {string}
 */
export function sniffDelimiter(lines) {
  const sample = lines.slice(0, 20).filter((line) => line.trim().length > 0)
  let best = ','
  let bestScore = 0
  for (const delimiter of DELIMITERS) {
    let score = 0
    for (const line of sample) score += line.split(delimiter).length - 1
    if (score > bestScore) {
      bestScore = score
      best = delimiter
    }
  }
  return best
}

const normalizeHeader = (value) => String(value ?? '').trim().toLowerCase().replace(/[\s_-]+/g, '')

/** Column aliases used when a source does not declare an explicit mapping. */
const COLUMN_ALIASES = {
  value: ['url', 'urls', 'uri', 'link', 'domain', 'domains', 'hostname', 'host', 'fqdn', 'ip', 'ipaddress', 'ipdst', 'ipsrc', 'address', 'srcip', 'dstip', 'ioc', 'indicator', 'value', 'sha256', 'sha1', 'md5', 'sha256hash', 'sha1hash', 'md5hash', 'cve', 'cveid', 'indicatorvalue', 'iocvalue'],
  category: ['threattype', 'threat', 'category', 'type', 'classification', 'malwaretype', 'iocclass'],
  context: ['comment', 'comments', 'description', 'details', 'reason', 'listingreason', 'info', 'title', 'name', 'summary', 'notes', 'note'],
  family: ['family', 'malware', 'malwarefamily', 'malwarename', 'variant'],
  firstSeen: ['firstseen', 'date', 'dateadded', 'dateaddedutc', 'listingdate', 'created', 'timestamp', 'published', 'firstseenutc'],
  lastSeen: ['lastseen', 'lastonline', 'updated', 'modified', 'lastseenutc'],
  confidence: ['confidence', 'confidencelevel', 'score'],
  tags: ['tags', 'tag', 'labels'],
}

const HEADER_HINT_RE = /(?:date|time|ip|url|domain|host|hash|sha|cve|threat|category|tag|port|reason|malware|family|confidence|type|value|indicator|ioc|comment|description|name|listing|src|dst)/i

function headerMatchesAlias(header, field) {
  const normalized = normalizeHeader(header)
  if (!normalized) return false
  return COLUMN_ALIASES[field].some((alias) => normalized === alias || normalized.startsWith(alias) || normalized.endsWith(alias))
}

function resolveColumnReference(reference, headerRow) {
  if (typeof reference === 'number' && Number.isInteger(reference)) return reference
  if (typeof reference !== 'string') return -1
  const normalized = normalizeHeader(reference)
  const exact = headerRow.findIndex((header) => normalizeHeader(header) === normalized)
  if (exact >= 0) return exact
  return headerRow.findIndex((header) => normalizeHeader(header).includes(normalized))
}

function detectHeaderMapping(headerRow) {
  const mapping = {}
  for (const field of Object.keys(COLUMN_ALIASES)) {
    const index = headerRow.findIndex((header) => headerMatchesAlias(header, field))
    if (index >= 0) mapping[field] = index
  }
  return mapping
}

function headerLooksReal(row) {
  if (!Array.isArray(row) || row.length === 0) return false
  const cells = row.map((cell) => cell.trim()).filter(Boolean)
  if (cells.length === 0) return false
  // A real header never contains parseable indicators: that would be a data
  // row (some CSV feeds have no header at all).
  for (const cell of cells) {
    if (buildRecord({ rawValue: cell })) return false
  }
  const hits = cells.filter((cell) => HEADER_HINT_RE.test(cell)).length
  return hits >= Math.max(1, Math.ceil(cells.length / 3))
}

/**
 * Infer a mapping for headerless CSV data by sampling the values.
 * @param {string[][]} rows
 * @returns {{mapping: object, typeHint?: string}}
 */
export function inferHeaderlessMapping(rows) {
  const sample = rows.slice(0, 25)
  const columnCount = Math.max(...sample.map((row) => row.length), 0)
  let valueIndex = -1
  let valueTypeHint
  let bestRate = 0
  let bestTypes = new Set()
  for (let column = 0; column < columnCount; column += 1) {
    let parsed = 0
    let total = 0
    let typeHint
    const types = new Set()
    for (const row of sample) {
      const cell = row[column]?.trim()
      if (!cell) continue
      total += 1
      const record = buildRecord({ rawValue: cell, typeHint: typeHintForColumn(cell) })
      if (record) {
        parsed += 1
        typeHint = record.type
        types.add(record.type)
      }
    }
    if (total === 0) continue
    const rate = parsed / total
    if (rate > bestRate && rate >= 0.6) {
      bestRate = rate
      valueIndex = column
      valueTypeHint = typeHint
      bestTypes = types
    }
  }
  if (valueIndex < 0) return { mapping: {} }
  const mapping = { value: valueIndex }
  // Only hint the type when the column is homogeneous; a mixed column
  // (domain/url/hash in one CSV) must let the extractor detect each value.
  if (bestTypes.size === 1 && valueTypeHint) {
    mapping.typeHint = valueTypeHint
  }
  // Date columns become firstSeen/lastSeen; other text columns become context.
  for (let column = 0; column < columnCount; column += 1) {
    if (column === valueIndex) continue
    const cells = sample.map((row) => row[column]?.trim()).filter(Boolean)
    if (cells.length === 0) continue
    const dates = cells.filter((cell) => toIsoDate(cell) !== undefined).length
    if (dates / cells.length >= 0.8) {
      if (mapping.firstSeen === undefined) mapping.firstSeen = column
      else if (mapping.lastSeen === undefined) mapping.lastSeen = column
      continue
    }
    const numeric = cells.filter((cell) => /^\d{1,3}$/.test(cell)).length
    if (numeric / cells.length >= 0.8) {
      mapping.confidence = column
      continue
    }
    if (mapping.context === undefined) mapping.context = column
  }
  return { mapping, typeHint: valueTypeHint }
}

function typeHintForColumn(cell) {
  if (/^[0-9a-f]{64}$/i.test(cell)) return 'sha256'
  if (/^[0-9a-f]{40}$/i.test(cell)) return 'sha1'
  if (/^[0-9a-f]{32}$/i.test(cell)) return 'md5'
  return undefined
}

/**
 * Extract records from a CSV payload.
 *
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const text = getPrimaryText(ctx)
  const options = ctx.options ?? {}
  const sourceTags = ctx.source?.tags ?? []
  const skipLines = Number(options.skipLines ?? 0)

  const rawLines = text.replace(/^\ufeff/, '').split(/\r?\n/)
  const delimiter = options.delimiter ?? sniffDelimiter(rawLines)

  // Commented header rows are common (abuse.ch SSLBL puts
  // `# Listingdate,SHA1,Listingreason` above the data); recover them.
  let commentedHeader = null
  const dataLines = []
  for (let index = 0; index < rawLines.length; index += 1) {
    let line = rawLines[index]
    if (index < skipLines) continue
    if (line.trim().length === 0) continue
    if (/^\s*(?:#|;|\/\/)/.test(line)) {
      const comment = line.replace(/^\s*(?:#|;|\/\/)\s*/, '')
      if (!commentedHeader && comment.includes(delimiter) && headerLooksReal(comment.split(delimiter))) {
        commentedHeader = comment
      }
      continue
    }
    dataLines.push(line)
  }
  // Guard against pathological input.
  const limited = dataLines.slice(0, MAX_ROWS + 1)
  if (dataLines.length > MAX_ROWS) ctx.warn?.('csv.row_cap', { cap: MAX_ROWS, total: dataLines.length })

  const rows = tokenizeCsv(limited.join('\n'), delimiter)
  if (rows.length === 0) throw new ParseError('CSV payload contained no rows', { url: ctx.primary?.finalUrl })

  let headerRow = null
  let dataRows = rows
  const explicitColumns = options.columns
  const explicitValues = explicitColumns ? Object.values(explicitColumns) : []

  if (explicitColumns && explicitValues.some((value) => typeof value === 'string')) {
    // Header names declared in the config: find the header row (the commented
    // one wins when present, which matches the abuse.ch exports).
    const configuredHeader = commentedHeader ? commentedHeader.split(delimiter) : rows[0]
    const resolved = {}
    let ok = true
    for (const [field, reference] of Object.entries(explicitColumns)) {
      const index = resolveColumnReference(reference, configuredHeader)
      if (index < 0) {
        ok = false
        ctx.warn?.('csv.column_not_found', { field, reference, headers: configuredHeader.slice(0, 12) })
      } else resolved[field] = index
    }
    if (!ok && Object.keys(resolved).length === 0) {
      throw new ParseError('configured CSV columns were not found in the payload', { url: ctx.primary?.finalUrl })
    }
    headerRow = configuredHeader
    dataRows = commentedHeader ? rows : rows.slice(1)
    var mapping = resolved
  } else if (explicitColumns) {
    // Numeric column references index the data rows directly: no header is
    // consumed (a commented header may still exist for humans).
    headerRow = commentedHeader ? commentedHeader.split(delimiter) : null
    var mapping2 = {}
    for (const [field, reference] of Object.entries(explicitColumns)) {
      const index = resolveColumnReference(reference, headerRow ?? [])
      if (index >= 0) mapping2[field] = index
    }
    if (Object.keys(mapping2).length === 0) throw new ParseError('configured CSV columns were not resolved', { url: ctx.primary?.finalUrl })
    dataRows = rows
    var mapping = mapping2
  } else {
    const candidateHeader = commentedHeader ? commentedHeader.split(delimiter) : rows[0]
    if (headerLooksReal(candidateHeader)) {
      headerRow = candidateHeader
      dataRows = commentedHeader ? rows : rows.slice(1)
      var mapping = detectHeaderMapping(candidateHeader)
    } else {
      dataRows = rows
      const inferred = inferHeaderlessMapping(rows)
      var mapping = inferred.mapping
    }
  }

  if (!mapping || mapping.value === undefined) {
    // Last chance: sniff the headerless mapping on the data rows.
    const inferred = inferHeaderlessMapping(dataRows)
    if (inferred.mapping.value === undefined) {
      throw new ParseError('could not identify an indicator column in the CSV payload', { url: ctx.primary?.finalUrl })
    }
    mapping = inferred.mapping
  }

  const headerNames = headerRow ?? []
  const typeHintFromHeader =
    mapTypeHint(headerNames[mapping.value]) ??
    mapTypeHint(headerNames[mapping.type]) ??
    mapping.typeHint
  const unmappedColumns = []
  const mappedSet = new Set(Object.values(mapping).filter((index) => typeof index === 'number'))
  for (let column = 0; column < Math.max(...dataRows.map((row) => row.length), 1); column += 1) {
    if (!mappedSet.has(column)) unmappedColumns.push(column)
  }

  const records = []
  let malformed = 0
  for (const row of dataRows) {
    if (row.length === 0) continue
    const rawValue = row[mapping.value]?.trim()
    if (!rawValue) continue
    const contextParts = []
    for (const column of unmappedColumns) {
      const cell = row[column]?.trim()
      if (cell && cell.length > 0) contextParts.push(cell)
    }
    const context = [
      mapping.context !== undefined ? row[mapping.context]?.trim() : '',
      contextParts.slice(0, 4).join(' | '),
    ].filter(Boolean).join(' | ')
    const categoryText = mapping.category !== undefined ? row[mapping.category]?.trim() ?? '' : ''
    const tagsCell = mapping.tags !== undefined ? row[mapping.tags] : undefined
    const typeHint = typeHintFromHeader ?? mapTypeHint(headerNames[mapping.value])
    const record = buildRecord({
      rawValue,
      typeHint,
      categoryText,
      context,
      family: mapping.family !== undefined ? row[mapping.family] : undefined,
      tags: toList(tagsCell),
      firstSeen: mapping.firstSeen !== undefined ? row[mapping.firstSeen] : undefined,
      lastSeen: mapping.lastSeen !== undefined ? row[mapping.lastSeen] : undefined,
      confidence: mapping.confidence !== undefined ? clampConfidence(row[mapping.confidence]) : undefined,
      feedUrl: ctx.primary?.finalUrl,
      sourceTags,
    })
    if (!record) {
      malformed += 1
      continue
    }
    // Header names are often informative (`threat`, `malware`), use them for
    // classification when the row itself is sparse.
    if (record.context.length === 0 && headerRow) {
      record.context = truncateContext(headerNames.join(' '), 300)
    }
    if (record.categories.length === 0) record.categories = mapCategoryText(record.context)
    records.push(record)
  }

  if (records.length === 0) {
    throw new ParseError(`no indicators parsed from ${dataRows.length} CSV rows${malformed ? ` (${malformed} malformed)` : ''}`, {
      url: ctx.primary?.finalUrl,
    })
  }
  if (malformed > 0) {
    // A handful of junk rows is normal for community feeds; only surface a
    // warning when the payload looks structurally wrong.
    const ratio = malformed / Math.max(1, records.length + malformed)
    const event = ratio > 0.25 ? 'csv.malformed_rows' : 'csv.skipped_rows'
    const log = ratio > 0.25 ? ctx.warn : ctx.logger?.debug
    ;(log ?? ctx.warn)?.call(ratio > 0.25 ? ctx : ctx.logger?.debug ? ctx.logger : ctx, event, { malformed, parsed: records.length })
  }
  ctx.logger?.debug?.('csv.parsed', { records: records.length, delimiter, columns: headerNames.slice(0, 10) })
  return records
}
