/**
 * `wechat-rss` format parser — WeChat public-account articles delivered through
 * a user-configured RSS bridge (wechat2rss / RSSHub style).
 *
 * Policy notes:
 *  - Direct `mp.weixin.qq.com` scraping is intentionally not implemented and
 *    rejected by source validation; only bridge feeds are configured.
 *  - These sources are disabled by default in the catalog. Enabling one means
 *    the operator is responsible for the bridge's terms of service.
 *  - Only indicator facts, the article title and the article URL are collected;
 *    article bodies are never stored or republished.
 *
 * The feed itself is parsed by the shared RSS engine; this module only changes
 * the article-content selector defaults for WeChat article HTML.
 */

import { parseFeed } from './rss.mjs'

export const meta = { needsPrimary: true, label: 'wechat-rss' }

/** Selectors used by WeChat article pages and their mirror/bridge renderings. */
export const WECHAT_ARTICLE_SELECTOR = '.rich_media_content, #js_content, article, .article-content, #js_article'

/** @param {object} ctx */
export async function parse(ctx) {
  const options = {
    fetchArticles: true,
    articleContentSelector: WECHAT_ARTICLE_SELECTOR,
    ...(ctx.options ?? {}),
  }
  return parseFeed(ctx, options)
}
