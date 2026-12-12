/**
 * `html-article` format parser — one or more fixed advisory/notice URLs.
 *
 * Used for quarterly advisories, single notices or pages without a stable
 * listing. `options.urls` is required by validation; each URL is fetched
 * through the shared HTTP client (rate-limited, bounded, decoded) and the
 * indicators are extracted from the configured content selector.
 */

import { ParseError, extractRecordsFromText, parseArticleHtml } from './common.mjs'

export const meta = { needsPrimary: false, label: 'html-article' }

const MAX_ARTICLES = 25

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const options = ctx.options ?? {}
  const sourceTags = ctx.source?.tags ?? []
  const urls = Array.isArray(options.urls) ? options.urls.filter((url) => /^https?:\/\//i.test(String(url))).slice(0, MAX_ARTICLES) : []
  if (urls.length === 0) throw new ParseError('html-article source has no options.urls', { url: ctx.source?.url })

  const records = []
  const seen = new Set()
  let fetched = 0
  let failed = 0
  let firstError

  for (const url of urls) {
    let page
    try {
      page = await ctx.fetch(url, {
        maxBytes: 8 * 1024 * 1024,
        encoding: ctx.source?.encoding,
        timeoutMs: ctx.source?.timeoutMs,
      })
    } catch (error) {
      failed += 1
      firstError = firstError ?? error
      ctx.warn?.('article.fetch_failed', { url, error: error instanceof Error ? error.message : String(error) })
      continue
    }
    const article = parseArticleHtml(page.text, { contentSelector: options.articleContentSelector })
    if (article.text.length === 0) {
      failed += 1
      ctx.warn?.('article.empty_content', { url: page.finalUrl ?? url })
      continue
    }
    fetched += 1
    for (const record of extractRecordsFromText({
      text: article.text,
      title: article.title,
      feedUrl: page.finalUrl ?? url,
      sourceTags,
      max: 2000,
    })) {
      const key = `${record.type}:${record.value}`
      if (seen.has(key)) continue
      seen.add(key)
      records.push(record)
    }
  }

  if (fetched === 0) {
    throw new ParseError(`all ${urls.length} article URLs failed${firstError ? `: ${firstError instanceof Error ? firstError.message : String(firstError)}` : ''}`, {
      url: urls[0],
    })
  }
  if (failed > 0) ctx.warn?.('html-article.partial_failure', { failed, fetched, total: urls.length })
  ctx.logger?.debug?.('html-article.parsed', { records: records.length, fetched })
  return records
}

