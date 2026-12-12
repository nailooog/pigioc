/**
 * Shared helpers for the format parsers: HTML loading, article extraction,
 * RSS/HTML text handling, context snippets and article fetching.
 *
 * Parsers never touch the network directly: they receive a `ctx` object from
 * `scripts/crawl/run.mjs` whose `fetch(url, options)` method is bound to the
 * resilient HTTP client (with per-source stats, auth headers and rate limits).
 */

import * as cheerio from 'cheerio'
import { extractIndicators, classifyContext, truncateContext, toIsoDate, defangValue } from '../extract.mjs'

/** Error raised when a payload cannot be parsed at all (source marked failed). */
export class ParseError extends Error {
  constructor(message, options = {}) {
    super(message)
    this.name = 'ParseError'
    this.url = options.url
  }
}

/** Return the primary payload text, or fail the source with a clear error. */
export function getPrimaryText(ctx) {
  const text = ctx?.primary?.text
  if (typeof text !== 'string' || text.length === 0) {
    throw new ParseError('empty response body', { url: ctx?.primary?.finalUrl ?? ctx?.source?.url })
  }
  return text
}

/** Browser-ish selectors that cover the advisory/article templates we crawl. */
export const DEFAULT_ARTICLE_SELECTOR = [
  'article',
  'main article',
  '.article-body',
  '.article-content',
  '.article__content',
  '.entry-content',
  '.post-content',
  '.content-body',
  '.content',
  '.rich_media_content',
  '#js_content',
  '#content',
  '.TRS_Editor',
  '.text',
].join(', ')

export const DEFAULT_MAX_ARTICLES = 20
export const DEFAULT_ARTICLE_MAX_BYTES = 8 * 1024 * 1024

const NOISE_SELECTOR =
  'script, style, noscript, iframe, svg, template, nav, footer, aside, form, header, ' +
  '.nav, .navbar, .menu, .header, .top, .breadcrumb, .crumb, .sidebar, .footer, .footer-main, ' +
  '.copyright, .friendlink, .share, .related, .recommend'

/** Resolve a possibly-relative href against a base URL; returns null when unsafe. */
export function resolveUrl(base, href) {
  if (typeof href !== 'string') return null
  const trimmed = href.trim()
  if (trimmed.length === 0 || trimmed.startsWith('#')) return null
  if (/^(?:javascript|data|mailto|tel):/i.test(trimmed)) return null
  try {
    const resolved = new URL(trimmed, base)
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null
    return resolved.toString()
  } catch {
    return null
  }
}

/** Collapse whitespace and strip control characters from extracted text. */
export function normalizeText(value) {
  if (typeof value !== 'string') return ''
  return value
    .replace(/\u00a0/g, ' ')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
}

/**
 * Convert an HTML document/fragment into visible text.
 *
 * @param {string} html
 * @param {object} [options]
 * @param {string} [options.selector] content root selector (first match wins)
 * @returns {{ text: string, title: string }}
 */
export function htmlToText(html, options = {}) {
  if (typeof html !== 'string' || html.trim().length === 0) return { text: '', title: '' }
  let $ = cheerio.load(html)
  const titleCandidates = [
    $('meta[property="og:title"]').attr('content'),
    $('meta[name="title"]').attr('content'),
    $('h1').first().text(),
    $('title').first().text(),
  ]
  const title = titleCandidates.map(normalizeText).find((candidate) => candidate.length > 0) ?? ''
  let root = null
  if (options.selector) {
    // Template selectors can match several containers; pick the one carrying
    // the most text (some sites have an empty teaser node and a real body).
    let bestLength = 0
    for (const element of $(options.selector).toArray()) {
      const candidate = $(element)
      const length = normalizeText(candidate.text()).length
      if (length > bestLength) {
        bestLength = length
        root = candidate
      }
    }
  }
  if (!root || root.length === 0) root = $('body')
  if (!root || root.length === 0) root = $.root()
  root.find(NOISE_SELECTOR).remove()
  let text = normalizeText(root.text())
  // Some government templates wrap the article in a nearly empty container and
  // place the body in a sibling. Fall back to the whole document body when the
  // configured selector yields nothing usable.
  if (text.length < 40 && options.selector) {
    const body = $('body')
    body.find(NOISE_SELECTOR).remove()
    const bodyText = normalizeText(body.text())
    if (bodyText.length > text.length) text = bodyText
  }
  // Free the cheerio document eagerly: list pages with hundreds of articles
  // would otherwise retain a lot of DOM state.
  $ = null
  return { text, title }
}

/**
 * Extract indicators from a title + text with per-indicator local context.
 *
 * @param {object} input
 * @param {string} input.text article/list item text
 * @param {string} [input.title] article title (used as context prefix)
 * @param {string} [input.feedUrl] URL the observation came from
 * @param {string[]} [input.sourceTags] tags applied to every observation
 * @param {number} [input.max] indicator cap
 * @param {boolean} [input.allowBenign] keep benign infrastructure domains
 * @param {string[]} [input.types] restrict indicator types
 * @returns {Array<object>} raw records `{value, type, categories, tags, family, cves, context, feedUrl}`
 */
export function extractRecordsFromText(input) {
  const {
    text = '',
    title = '',
    feedUrl,
    sourceTags = [],
    max = 2000,
    allowBenign = false,
    types,
  } = input
  if (typeof text !== 'string' || text.length === 0) return []
  const indicators = extractIndicators(text, { max, allowBenign, types })
  if (indicators.length === 0) return []
  const heading = normalizeText(title)
  const classification = classifyContext(`${heading} ${text.slice(0, 4000)}`, { sourceTags })
  const seen = new Set()
  const records = []
  for (const indicator of indicators) {
    if (seen.has(indicator.value)) continue
    seen.add(indicator.value)
    const snippet = snippetFor(text, indicator)
    const context = truncateContext(heading && snippet ? `${heading} — ${snippet}` : heading || snippet, 300)
    records.push({
      value: indicator.value,
      type: indicator.type,
      categories: classification.categories,
      tags: classification.tags,
      family: classification.family,
      cves: classification.cves,
      context,
      ...(feedUrl ? { feedUrl } : {}),
    })
  }
  return records
}

/** Find a short window of text around an indicator occurrence. */
export function snippetFor(text, indicator, radius = 120) {
  if (typeof text !== 'string' || text.length === 0) return ''
  const candidates = [indicator.raw, indicator.value, indicator.defanged, defangValue(indicator.value)]
    .filter((candidate) => typeof candidate === 'string' && candidate.length > 0)
  const haystack = text.toLowerCase()
  for (const candidate of candidates) {
    const index = haystack.indexOf(String(candidate).toLowerCase())
    if (index < 0) continue
    const start = Math.max(0, index - radius)
    const end = Math.min(text.length, index + String(candidate).length + radius)
    return normalizeText(`${start > 0 ? '…' : ''}${text.slice(start, end)}${end < text.length ? '…' : ''}`)
  }
  return ''
}

/**
 * Load an HTML page and extract article metadata.
 *
 * @param {string} html
 * @param {object} options
 * @param {string} [options.contentSelector]
 * @param {string} [options.titleFallback]
 */
export function parseArticleHtml(html, options = {}) {
  const { text, title } = htmlToText(html, { selector: options.contentSelector })
  const finalTitle = normalizedTitle(options.titleFallback) || title
  return { text, title: finalTitle }
}

function normalizedTitle(value) {
  return typeof value === 'string' ? normalizeText(value) : ''
}

/**
 * Fetch one article and extract its indicators. Network errors are reported as
 * warnings and skipped so one dead link cannot fail a source.
 *
 * @param {object} ctx parser context
 * @param {string} url
 * @param {object} [options]
 * @returns {Promise<Array<object>|null>}
 */
export async function fetchArticleRecords(ctx, url, options = {}) {
  const {
    contentSelector = DEFAULT_ARTICLE_SELECTOR,
    titleFallback,
    sourceTags = [],
    max = 1000,
    types,
  } = options
  let page
  try {
    page = await ctx.fetch(url, {
      maxBytes: DEFAULT_ARTICLE_MAX_BYTES,
      encoding: ctx.source?.encoding,
      timeoutMs: ctx.source?.timeoutMs,
    })
  } catch (error) {
    ctx.warn?.('article.fetch_failed', { url, error: errorMessage(error) })
    return null
  }
  const article = parseArticleHtml(page.text, { contentSelector, titleFallback })
  if (article.text.length < 30) {
    ctx.warn?.('article.empty_content', { url })
    return null
  }
  return extractRecordsFromText({
    text: article.text,
    title: article.title,
    feedUrl: page.finalUrl ?? url,
    sourceTags,
    max,
    types,
  })
}

/**
 * Fetch a bounded list of article URLs sequentially (respecting the HTTP
 * client's per-host rate limiting) and merge the extracted records.
 *
 * @param {object} ctx
 * @param {string[]} urls
 * @param {object} [options]
 * @returns {Promise<{records: object[], fetched: number, failed: number}>}
 */
export async function fetchArticleBatch(ctx, urls, options = {}) {
  const { maxArticles = DEFAULT_MAX_ARTICLES, maxRecords = 2000 } = options
  const records = []
  const seen = new Set()
  let fetched = 0
  let failed = 0
  for (const url of dedupeStrings(urls)) {
    if (fetched >= maxArticles || records.length >= maxRecords) break
    const articleRecords = await fetchArticleRecords(ctx, url, options)
    if (articleRecords === null) {
      failed += 1
      continue
    }
    fetched += 1
    for (const record of articleRecords) {
      if (seen.has(record.value)) continue
      seen.add(record.value)
      records.push(record)
      if (records.length >= maxRecords) break
    }
  }
  return { records, fetched, failed }
}

/** Stable unique string list preserving order. */
export function dedupeStrings(values) {
  const seen = new Set()
  const out = []
  for (const value of values ?? []) {
    if (typeof value !== 'string' || value.length === 0) continue
    if (seen.has(value)) continue
    seen.add(value)
    out.push(value)
  }
  return out
}

/** Error message helper. */
export function errorMessage(error) {
  return error instanceof Error ? error.message : String(error)
}

/**
 * Map a feed-provided date to ISO-8601, with a fallback to "now" for records
 * that need a first/last seen value.
 */
export function isoOrUndefined(value) {
  return toIsoDate(value)
}

/** Append a query parameter to a URL without clobbering existing params. */
export function withQueryParam(url, param, value) {
  const parsed = new URL(url)
  parsed.searchParams.set(param, String(value))
  return parsed.toString()
}
