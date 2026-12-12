/**
 * `hosts` format parser — hosts-file / DNS blocklists
 * (`0.0.0.0 domain`, `127.0.0.1 domain`, `:: domain`, `::1 domain`).
 */

import { THREAT_CATEGORIES, classifyContext, normalizeDomain, truncateContext } from '../extract.mjs'
import { ParseError, getPrimaryText } from './common.mjs'

export const meta = { needsPrimary: true, label: 'hosts' }

/** Address literals that hosts blocklists use as sinks and that are not IOCs. */
const SINK_ADDRESSES = new Set(['0.0.0.0', '127.0.0.1', '::', '::1', '255.255.255.255', '127.0.0.2'])

/**
 * @param {object} ctx
 * @returns {Promise<object[]>}
 */
export async function parse(ctx) {
  const text = getPrimaryText(ctx)
  const options = ctx.options ?? {}
  const commentPrefix = typeof options.commentPrefix === 'string' && options.commentPrefix.length > 0 ? options.commentPrefix : '#'
  const sourceTags = ctx.source?.tags ?? []
  const lines = text.replace(/^\ufeff/, '').split(/\r?\n/)
  const records = []
  let malformed = 0

  for (const rawLine of lines) {
    const line = rawLine.trim()
    if (line.length === 0) continue
    if (line.startsWith(commentPrefix) || line.startsWith('#') || line.startsWith(';')) continue
    if (/^localhost\b/i.test(line)) continue

    let address = ''
    let host = ''
    let comment = ''
    const commentIndex = line.indexOf('#')
    const effective = commentIndex >= 0 ? line.slice(0, commentIndex).trim() : line
    if (commentIndex >= 0) comment = line.slice(commentIndex + 1).trim()

    const fields = effective.split(/\s+/)
    if (fields.length >= 2 && (SINK_ADDRESSES.has(fields[0]) || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(fields[0]) || fields[0].includes(':'))) {
      address = fields[0]
      host = fields[1]
    } else if (fields.length === 1) {
      host = fields[0]
    } else {
      malformed += 1
      continue
    }

    // Skip sink addresses entirely: the observable IOC is the hostname.
    const domain = normalizeDomain(host)
    if (!domain) {
      malformed += 1
      continue
    }
    const classification = classifyContext(comment || domain, { sourceTags })
    const categories = new Set(classification.categories)
    for (const tag of sourceTags) if (THREAT_CATEGORIES.has(tag)) categories.add(tag)
    records.push({
      value: host,
      type: 'domain',
      tags: classification.tags,
      categories: [...categories],
      family: classification.family,
      cves: classification.cves,
      context: truncateContext(comment, 300),
      ...(address ? { sinkAddress: address } : {}),
    })
  }

  if (records.length === 0) {
    throw new ParseError('hosts file contained no valid hostnames', {
      url: ctx.primary?.finalUrl ?? ctx.source?.url,
    })
  }
  if (malformed > 0) {
    const ratio = malformed / Math.max(1, malformed + records.length)
    if (ratio > 0.25) ctx.warn?.('hosts.malformed_lines', { malformed, parsed: records.length })
    else ctx.logger?.debug?.('hosts.skipped_lines', { malformed, parsed: records.length })
  }
  return records
}
