/**
 * `api` format parser — JSON HTTP APIs with optional pagination.
 *
 * The URL from the source config is fetched through the shared HTTP client,
 * which applies auth headers, rate limiting, retries and caching. Supported
 * pagination styles (all optional, see `docs/SOURCES.md`):
 *
 *  - `page`:   `?page=1`, `?page=2`, … (`start`, `maxPages`, optional `pageSizeParam`/`pageSize`)
 *  - `offset`: `?offset=0`, `?offset=100`, … (`offsetParam`, `pageSize`)
 *  - `cursor`: `?cursor=<value>` where `<value>` comes from `nextPath` in the response
 *  - `link`:   next page URL read from `nextPath` in the response
 *
 * The item/field mapping is identical to the `json` format.
 */

import { getPath } from './fields.mjs'
import { itemToRecords, parseJsonPayload, resolveItems } from './json.mjs'
import { ParseError, errorMessage } from './common.mjs'

export const meta = { needsPrimary: false, label: 'api' }

/** Append/merge a query parameter. */
function withQuery(url, param, value) {
  try {
    const parsed = new URL(url)
    parsed.searchParams.set(param, String(value))
    return parsed.toString()
  } catch {
    throw new ParseError(`invalid API URL: ${url}`, { url })
  }
}

/** Resolve a next-page reference against the current URL. */
function resolveNextUrl(baseUrl, next) {
  if (typeof next !== 'string' || next.length === 0) return null
  try {
    return new URL(next, baseUrl).toString()
  } catch {
    return null
  }
}

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const options = ctx.options ?? {}
  const pagination = options.pagination ?? null
  const baseUrl = ctx.url
  if (typeof baseUrl !== 'string' || baseUrl.length === 0) {
    throw new ParseError('api source has no resolved URL', { url: ctx.source?.url })
  }
  const feedUrlContext = { sourceTags: ctx.source?.tags ?? [], feedUrl: baseUrl }
  const fields = options.fields ?? {}
  const records = []
  const seen = new Set()
  const pages = []

  const consumePage = (document, pageUrl) => {
    const { items } = resolveItems(document, options.itemsPath)
    let added = 0
    for (const item of items) {
      let itemRecords
      try {
        itemRecords = itemToRecords(item, fields, { ...feedUrlContext, feedUrl: pageUrl })
      } catch (error) {
        ctx.warn?.('api.item_failed', { url: pageUrl, error: errorMessage(error) })
        continue
      }
      for (const record of itemRecords) {
        const key = `${record.type}:${record.value}`
        if (seen.has(key)) continue
        seen.add(key)
        records.push(record)
        added += 1
      }
    }
    return { items, added }
  }

  const fetchPage = async (pageUrl) => {
    const response = await ctx.fetch(pageUrl, { maxBytes: 64 * 1024 * 1024 })
    const document = parseJsonPayload(response.text, pageUrl)
    pages.push(response.finalUrl ?? pageUrl)
    return { document, pageUrl: response.finalUrl ?? pageUrl }
  }

  try {
    if (!pagination || !pagination.type) {
      const { document, pageUrl } = await fetchPage(baseUrl)
      consumePage(document, pageUrl)
    } else if (pagination.type === 'page') {
      const param = pagination.param ?? 'page'
      const start = Number.isInteger(pagination.start) ? pagination.start : 1
      const maxPages = Number.isInteger(pagination.maxPages) ? pagination.maxPages : 10
      for (let index = 0; index < maxPages; index += 1) {
        let pageUrl = withQuery(baseUrl, param, start + index)
        if (pagination.pageSizeParam && pagination.pageSize) {
          pageUrl = withQuery(pageUrl, pagination.pageSizeParam, pagination.pageSize)
        }
        const { document, pageUrl: finalUrl } = await fetchPage(pageUrl)
        const { items, added } = consumePage(document, finalUrl)
        if (items.length === 0 || added === 0) break
      }
    } else if (pagination.type === 'offset') {
      const param = pagination.offsetParam ?? 'offset'
      const pageSize = Number.isInteger(pagination.pageSize) ? pagination.pageSize : 100
      const start = Number.isInteger(pagination.start) ? pagination.start : 0
      const maxPages = Number.isInteger(pagination.maxPages) ? pagination.maxPages : 10
      for (let index = 0; index < maxPages; index += 1) {
        const pageUrl = withQuery(baseUrl, param, start + index * pageSize)
        const { document, pageUrl: finalUrl } = await fetchPage(pageUrl)
        const { items, added } = consumePage(document, finalUrl)
        if (items.length === 0 || added === 0 || items.length < pageSize) break
      }
    } else if (pagination.type === 'cursor') {
      const param = pagination.cursorParam ?? 'cursor'
      const nextPath = pagination.nextPath ?? 'next'
      const maxPages = Number.isInteger(pagination.maxPages) ? pagination.maxPages : 10
      let cursor = undefined
      for (let index = 0; index < maxPages; index += 1) {
        const pageUrl = cursor === undefined ? baseUrl : withQuery(baseUrl, param, cursor)
        const { document, pageUrl: finalUrl } = await fetchPage(pageUrl)
        const { items, added } = consumePage(document, finalUrl)
        const next = getPath(document, nextPath)
        if (items.length === 0 || added === 0) break
        if (next === undefined || next === null || next === '') break
        cursor = typeof next === 'object' ? JSON.stringify(next) : next
      }
    } else if (pagination.type === 'link') {
      const nextPath = pagination.nextPath ?? 'next'
      const maxPages = Number.isInteger(pagination.maxPages) ? pagination.maxPages : 10
      let pageUrl = baseUrl
      for (let index = 0; index < maxPages; index += 1) {
        const { document, pageUrl: finalUrl } = await fetchPage(pageUrl)
        const { items, added } = consumePage(document, finalUrl)
        if (items.length === 0 || added === 0) break
        const next = resolveNextUrl(finalUrl, getPath(document, nextPath))
        if (!next) break
        pageUrl = next
      }
    } else {
      throw new ParseError(`unsupported pagination type "${String(pagination.type)}"`, { url: baseUrl })
    }
  } catch (error) {
    if (pages.length === 0) throw error
    // Later pages failing is a degraded source, not a failed one.
    ctx.warn?.('api.page_failed', { error: errorMessage(error), pages: pages.length })
  }

  if (records.length === 0) ctx.warn?.('api.no_indicators', { pages: pages.length })
  ctx.logger?.debug?.('api.parsed', { records: records.length, pages: pages.length })
  return records
}
