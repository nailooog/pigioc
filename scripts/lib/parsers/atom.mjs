/**
 * `atom` format parser — Atom 1.0 feeds.
 *
 * Atom is handled by the shared RSS/Atom engine; this module exists so that
 * `format: atom` sources get a dedicated entry point (and so the format list in
 * `sources/SCHEMA.md` maps 1:1 to parser modules).
 */

import { parseFeed } from './rss.mjs'

export const meta = { needsPrimary: true, label: 'atom' }

/** @param {object} ctx */
export async function parse(ctx) {
  return parseFeed(ctx)
}
