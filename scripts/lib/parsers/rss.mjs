/**
 * `rss` / `atom` format parsers (plus the shared feed engine used by
 * `wechat-rss`).
 *
 * Records come from two places:
 *  1. indicators embedded in item titles/descriptions (typical for DNS/IP
 *     blocklists published through RSS), and
 *  2. optionally, indicators extracted from the linked HTML article
 *     (`options.fetchArticles`, bounded by `options.maxArticles`).
 *
 * The parser accepts RSS 2.0, RSS 1.0 (RDF), Atom 1.0 and malformed variants
 * that are common in the wild (broken entities, CDATA sections, feeds served
 * with `Content-Type: text/html`, …).
 */

import { XMLParser } from 'fast-xml-parser'
import {
  classifyContext,
  parseCell,
  toIsoDate,
  truncateContext,
} from '../extract.mjs'
import {
  ParseError,
  errorMessage,
  extractRecordsFromText,
  fetchArticleBatch,
  getPrimaryText,
  htmlToText,
  normalizeText,
  resolveUrl,
} from './common.mjs'

export const meta = { needsPrimary: true, label: 'rss' }

/** XML parsing options shared by all feed parsers. */
export const XML_OPTIONS = {
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  textNodeName: '#text',
  removeNSPrefix: true,
  trimValues: true,
  parseTagValue: false,
  parseAttributeValue: false,
  cdataPropName: '#cdata',
  allowBooleanAttributes: true,
  processEntities: true,
  htmlEntities: true,
}

/** Parse XML into a plain object; throws `ParseError` on malformed XML. */
export function parseXml(text, url) {
  const cleaned = text.replace(/^\ufeff/, '')
  try {
    return new XMLParser(XML_OPTIONS).parse(cleaned)
  } catch (error) {
    throw new ParseError(`invalid XML feed: ${errorMessage(error).slice(0, 200)}`, { url })
  }
}

/** Return the first text-ish value of an XML node (object/array/string). */
export function firstNodeValue(node, keys = ['#text', '#cdata']) {
  if (node === undefined || node === null) return undefined
  if (typeof node === 'string') return node
  if (typeof node === 'number') return String(node)
  if (Array.isArray(node)) {
    for (const entry of node) {
      const value = firstNodeValue(entry, keys)
      if (value !== undefined) return value
    }
    return undefined
  }
  if (typeof node === 'object') {
    for (const key of keys) {
      const value = node[key]
      if (value !== undefined && value !== null && String(value).trim().length > 0) return String(value)
    }
  }
  return undefined
}

/** Extract a text field from an item node (handles CDATA/plain/nested). */
export function itemText(item, ...keys) {
  for (const key of keys) {
    const value = firstNodeValue(item?.[key])
    if (typeof value === 'string' && value.trim().length > 0) return value.trim()
  }
  return ''
}

/** Resolve the alternate/http link of an RSS or Atom item. */
export function extractItemLink(item, baseUrl) {
  if (item === undefined || item === null) return null
  const linkNode = item.link ?? item.guid ?? item.id
  if (linkNode === undefined || linkNode === null) return null
  if (typeof linkNode === 'string') {
    const trimmed = linkNode.trim()
    if (trimmed.length === 0) return null
    return /^https?:\/\//i.test(trimmed) ? trimmed : resolveUrl(baseUrl, trimmed)
  }
  if (Array.isArray(linkNode)) {
    let fallback = null
    for (const candidate of linkNode) {
      const resolved = extractItemLink({ link: candidate }, baseUrl)
      if (!resolved) continue
      const relation = candidate && typeof candidate === 'object' ? String(candidate['@_rel'] ?? '') : ''
      const type = candidate && typeof candidate === 'object' ? String(candidate['@_type'] ?? '') : ''
      if (/alternate/i.test(relation) || /html/i.test(type)) return resolved
      if (!fallback) fallback = resolved
    }
    return fallback
  }
  if (typeof linkNode === 'object') {
    const href = linkNode['@_href'] ?? firstNodeValue(linkNode)
    if (typeof href !== 'string' || href.trim().length === 0) return null
    const trimmed = href.trim()
    return /^https?:\/\//i.test(trimmed) ? trimmed : resolveUrl(baseUrl, trimmed)
  }
  return null
}

/** Locate the item array in the supported feed shapes. */
export function resolveFeedItems(document) {
  if (!document || typeof document !== 'object') return []
  const candidates = [
    document.rss?.channel?.item,
    document.channel?.item,
    document.RDF?.item,
    document.feed?.entry,
    document.rss?.channel?.entry,
    document.rss?.item,
    document.item,
    document.entry,
  ]
  for (const candidate of candidates) {
    if (Array.isArray(candidate)) return candidate
    if (candidate && typeof candidate === 'object') return [candidate]
  }
  return []
}

/** Convert an HTML-ish fragment to plain text, tolerating plain text input. */
function toPlainText(value) {
  if (typeof value !== 'string' || value.trim().length === 0) return ''
  if (/<[a-z][\s\S]*>/i.test(value)) return htmlToText(value).text
  return normalizeText(value)
}

/** Extract the plain-text title/body/date of a feed item. */
export function itemContent(item) {
  const title = normalizeText(toPlainText(itemText(item, 'title')))
  const body = [
    itemText(item, 'description'),
    itemText(item, 'summary'),
    firstNodeValue(item?.content),
    itemText(item, 'encoded'),
    itemText(item, 'content'),
  ]
    .map(toPlainText)
    .filter(Boolean)
    .join(' ')
  const publishedAt = itemText(item, 'pubDate', 'published', 'updated', 'date', 'created')
  return { title, body: normalizeText(body), publishedAt }
}

/**
 * Parse one feed payload into intermediate records.
 *
 * @param {object} ctx parser context
 * @param {object} [feedOptions] overrides merged over `ctx.options`
 * @returns {Promise<object[]>}
 */
export async function parseFeed(ctx, feedOptions = {}) {
  const text = getPrimaryText(ctx)
  const options = { ...(ctx.options ?? {}), ...feedOptions }
  const sourceTags = ctx.source?.tags ?? []
  const feedUrl = ctx.primary?.finalUrl ?? ctx.source?.url
  const document = parseXml(text, feedUrl)
  const items = resolveFeedItems(document)
  const records = []
  const seen = new Set()
  const links = []
  const maxRecords = ctx.maxRecords ?? 10_000

  const push = (record) => {
    const key = `${record.type}:${record.value}`
    if (seen.has(key) || records.length >= maxRecords) return false
    seen.add(key)
    records.push(record)
    return true
  }

  for (const item of items) {
    if (records.length >= maxRecords) break
    const { title, body, publishedAt } = itemContent(item)
    const link = extractItemLink(item, feedUrl)
    const itemUrl = link ?? feedUrl
    const publishedIso = toIsoDate(publishedAt)
    const startIndex = records.length

    for (const extracted of extractRecordsFromText({
      text: [title, body].filter(Boolean).join(' '),
      title,
      feedUrl: itemUrl,
      sourceTags,
      max: Math.min(500, maxRecords - records.length),
    })) {
      push(extracted)
    }

    if (options.includeLinkAsIoc === true && link) {
      const normalized = parseCell(link)
      if (normalized) {
        const classification = classifyContext(`${title} ${body}`, { sourceTags })
        push({
          value: link,
          type: normalized.type,
          categories: classification.categories,
          tags: classification.tags,
          family: classification.family,
          cves: classification.cves,
          context: truncateContext(title || body, 300),
          feedUrl: itemUrl,
        })
      }
    }

    if (publishedIso) {
      for (let index = startIndex; index < records.length; index += 1) {
        if (!records[index].firstSeen) records[index].firstSeen = publishedIso
        if (!records[index].lastSeen) records[index].lastSeen = publishedIso
      }
    }

    if (link && /^https?:\/\//i.test(link)) links.push(link)
  }

  if (options.fetchArticles === true && links.length > 0) {
    const maxArticles = options.maxArticles ?? 20
    const { records: articleRecords, failed } = await fetchArticleBatch(ctx, links, {
      maxArticles,
      contentSelector: options.articleContentSelector,
      sourceTags,
      maxRecords: Math.max(0, maxRecords - records.length),
    })
    for (const record of articleRecords) push(record)
    if (failed > 0) ctx.warn?.('rss.article_failures', { failed, attempted: Math.min(links.length, maxArticles) })
  }

  ctx.logger?.debug?.('rss.parsed', { records: records.length, items: items.length })
  return records
}

/** @param {object} ctx */
export async function parse(ctx) {
  return parseFeed(ctx)
}
