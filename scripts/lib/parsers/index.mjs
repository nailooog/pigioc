/**
 * Format parser registry.
 *
 * Each module under `scripts/lib/parsers/` exports:
 *  - `meta`: `{ needsPrimary: boolean, label: string }` where `needsPrimary`
 *    means the crawl orchestrator must fetch `source.url` and pass the decoded
 *    payload as `ctx.primary`,
 *  - `parse(ctx)`: async function returning intermediate records
 *    `{value, type?, categories?, tags?, family?, cves?, context?, firstSeen?,
 *      lastSeen?, confidenceHint?, feedUrl?}`.
 */

import * as txt from './txt.mjs'
import * as hosts from './hosts.mjs'
import * as csv from './csv.mjs'
import * as json from './json.mjs'
import * as rss from './rss.mjs'
import * as atom from './atom.mjs'
import * as stix from './stix.mjs'
import * as misp from './misp.mjs'
import * as htmlList from './html-list.mjs'
import * as htmlArticle from './html-article.mjs'
import * as wechatRss from './wechat-rss.mjs'
import * as api from './api.mjs'

/** Map of format name (as used in `sources/SCHEMA.md`) to parser module. */
export const PARSERS = {
  txt,
  hosts,
  csv,
  json,
  rss,
  atom,
  stix,
  misp,
  'html-list': htmlList,
  'html-article': htmlArticle,
  'wechat-rss': wechatRss,
  api,
}

/**
 * Look up the parser for a format.
 * @param {string} format
 * @returns {typeof txt|null}
 */
export function getParser(format) {
  return Object.prototype.hasOwnProperty.call(PARSERS, format) ? PARSERS[format] : null
}

/** Whether the orchestator must pre-fetch `source.url` for this format. */
export function parserNeedsPrimary(format) {
  const parser = getParser(format)
  return parser ? parser.meta.needsPrimary !== false : true
}

/**
 * Parse one source using its configured format.
 *
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parseSource(ctx) {
  const format = ctx?.source?.format
  const parser = getParser(format)
  if (!parser) throw new Error(`unsupported source format "${String(format)}"`)
  return parser.parse(ctx)
}

export const FORMAT_LIST = Object.keys(PARSERS)
