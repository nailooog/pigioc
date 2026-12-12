/**
 * `html-list` format parser — generic listing pages (CERT/national/vendor
 * advisory indexes) with optional article fetching.
 *
 * The list itself often contains the IOC (e.g. a malicious domain in a
 * headline); when `fetchArticles` is enabled the linked advisory pages are
 * fetched (bounded and rate-limited) and indicators are extracted from the
 * article text with a short context snippet. Article bodies are never stored.
 */

import * as cheerio from 'cheerio'
import { toIsoDate } from '../extract.mjs'
import {
  ParseError,
  dedupeStrings,
  errorMessage,
  extractRecordsFromText,
  fetchArticleRecords,
  getPrimaryText,
  normalizeText,
  resolveUrl,
} from './common.mjs'

export const meta = { needsPrimary: true, label: 'html-list' }

const MAX_ITEMS = 500

/**
 * Parse a listing page into item descriptors (title/link/date/text).
 *
 * @param {string} html
 * @param {string} pageUrl
 * @param {object} options
 * @returns {Array<{title: string, link: string|null, date: string, text: string}>}
 */
export function parseListItems(html, pageUrl, options = {}) {
  const $ = cheerio.load(html)
  const baseHref = $('base[href]').attr('href')
  const baseUrl = resolveUrl(pageUrl, baseHref) ?? pageUrl
  const itemSelector = options.itemSelector
  if (typeof itemSelector !== 'string' || itemSelector.length === 0) {
    throw new ParseError('html-list source has no options.itemSelector', { url: pageUrl })
  }
  let elements = $(itemSelector).toArray()
  if (elements.length === 0) {
    // Some CMS templates nest the item selector differently; try a slightly
    // relaxed lookup before giving up (do not add arbitrary fallbacks).
    throw new ParseError(`itemSelector "${itemSelector}" matched no elements`, { url: pageUrl })
  }
  const items = []
  for (const element of elements.slice(0, MAX_ITEMS)) {
    const $element = $(element)
    const linkSelector = options.linkSelector ?? 'a[href]'
    const titleSelector = options.titleSelector ?? 'a'
    const linkHref = $element.find(linkSelector).first().attr('href') ?? $element.attr('href')
    const link = resolveUrl(baseUrl, linkHref)
    const title = normalizeText($element.find(titleSelector).first().text()) || normalizeText($element.text()).slice(0, 200)
    let date = ''
    if (options.dateSelector) {
      const dateNode = $element.find(options.dateSelector).first()
      date = normalizeText(dateNode.attr('datetime') ?? dateNode.attr('content') ?? dateNode.text())
    }
    const text = normalizeText($element.text())
    if (text.length === 0 && !link) continue
    items.push({ title, link, date, text })
  }
  return items
}

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const html = getPrimaryText(ctx)
  const options = ctx.options ?? {}
  const sourceTags = ctx.source?.tags ?? []
  const pageUrl = ctx.primary?.finalUrl ?? ctx.source?.url
  const items = parseListItems(html, pageUrl, options)
  if (items.length === 0) throw new ParseError('listing page contained no items', { url: pageUrl })

  const records = []
  const seen = new Set()
  const links = []
  const linkTitles = new Map()
  const push = (record) => {
    const key = `${record.type}:${record.value}`
    if (seen.has(key)) return false
    seen.add(key)
    records.push(record)
    return true
  }

  for (const item of items) {
    const dateIso = toIsoDate(item.date)
    const extracted = extractRecordsFromText({
      text: [item.title, item.text].filter(Boolean).join(' — '),
      title: item.title,
      feedUrl: item.link ?? pageUrl,
      sourceTags,
      max: 100,
    })
    for (const record of extracted) {
      if (dateIso) {
        record.firstSeen = record.firstSeen ?? dateIso
        record.lastSeen = record.lastSeen ?? dateIso
      }
      push(record)
    }
    if (item.link && /^https?:\/\//i.test(item.link)) {
      links.push(item.link)
      if (!linkTitles.has(item.link)) linkTitles.set(item.link, item.title)
    }
  }

  if (options.fetchArticles === true && links.length > 0) {
    const maxArticles = options.maxArticles ?? 20
    let fetched = 0
    let failed = 0
    for (const link of dedupeStrings(links)) {
      if (fetched >= maxArticles) break
      const articleRecords = await fetchArticleRecords(ctx, link, {
        contentSelector: options.articleContentSelector,
        titleFallback: linkTitles.get(link),
        sourceTags,
        max: 500,
      })
      if (articleRecords === null) {
        failed += 1
        continue
      }
      fetched += 1
      for (const record of articleRecords) {
        const key = `${record.type}:${record.value}`
        if (seen.has(key)) continue
        seen.add(key)
        records.push(record)
      }
    }
    if (failed > 0) ctx.warn?.('html-list.article_failures', { failed, fetched, attempted: Math.min(links.length, maxArticles) })
  }

  if (records.length === 0) ctx.warn?.('html-list.no_indicators', { items: items.length })
  ctx.logger?.debug?.('html-list.parsed', { records: records.length, items: items.length })
  return records
}
