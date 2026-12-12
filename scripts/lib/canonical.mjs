/**
 * Indicator canonicalization.
 *
 * Every value that enters the published dataset goes through this module:
 * defanged text is refanged, then the value is parsed with a strict,
 * type-specific parser and re-serialized into the one canonical form used as
 * the lookup key. `detectType()` makes a best-effort guess when the crawler did
 * not supply a usable type hint.
 *
 * Canonical forms:
 *   ipv4   dotted quad, no leading zeros                       `1.2.3.4`
 *   ipv6   RFC 5952 lowercase, longest zero run compressed     `2001:db8::1`
 *   domain lowercase ASCII / punycode, no trailing dot         `xn--bcher-kva.example`
 *   url    http(s), lowercase scheme+host, no default port,    `https://example.com/a?b=c`
 *          no fragment, no credentials, percent-encoding normalized
 *   md5/sha1/sha256  lowercase hex with exact length
 *   cve    uppercase `CVE-YYYY-NNNN[NNN]`
 *   cidr   masked network address + prefix                     `1.2.3.0/24`
 *
 * All functions are pure and dependency-free apart from `tldts` (public suffix
 * validation) and `node:net` (cross-checking IP literals).
 */
import { isIP } from 'node:net'
import { parse as parseTld } from 'tldts'

export const IOC_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve', 'cidr']
export const IP_TYPES = ['ipv4', 'ipv6']
export const HASH_TYPES = ['md5', 'sha1', 'sha256']

export const HASH_LENGTHS = { md5: 32, sha1: 40, sha256: 64 }
export const TYPE_RANK = Object.fromEntries(IOC_TYPES.map((type, index) => [type, index]))

const DOMAIN_MAX_LENGTH = 253
const URL_MAX_LENGTH = 4096
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const CVE_RE = /^CVE[-_./\u2013\u2014](\d{4})[-_./\u2013\u2014](\d{4,7})$/i
const HASH_RE = /^[a-f0-9]+$/i

/** TLDs that are not in the IANA root but are still meaningful in threat data. */
const SPECIAL_TLDS = new Set(['onion', 'i2p'])

/**
 * Refang commonly defanged indicator text.
 *
 * Handles `hxxp`/`hxxps`, `[.]`, `(.)`, `{.}`, `[dot]`, `\.`, full-width dots,
 * `[:]`, `[://]`, `[at]` and zero-width characters. Keeps the result trimmed
 * and strips common wrapper characters.
 *
 * @param {unknown} input
 * @returns {string}
 */
export function refang(input) {
  if (typeof input !== 'string') return ''
  let text = input
    .replace(/[\u200b-\u200d\ufeff]/g, '')
    .replace(/\u3000/g, ' ')
    .trim()

  // Wrapper characters often added around list items: <>, (), [], quotes,
  // markdown backticks, trailing sentence punctuation. IPv6 literals end in
  // colons ("2001:db8::") and start with them ("::1"), so punctuation
  // stripping must never eat their colons.
  text = text.replace(/^[\s"'`"''<>\[\]{}]+/, '').replace(/[\s"'`"''<>\[\]{}]+$/, '')
  const ipv6Like = /^[0-9a-fA-F:.]+(?:\/\d{1,3})?$/.test(text) && text.includes(':')
  if (!ipv6Like) text = text.replace(/[.,;:!?]+$/, '')

  // Full-width / CJK dots.
  text = text
    .replace(/[\uff0e\u2024\u2027\u3002\uff61]/g, '.')
    .replace(/\u2013|\u2014/g, '-')

  // Escaped dots: 1\.2\.3\.4
  text = text.replace(/\\\./g, '.')

  // Bracket/parenthesis dot variants.
  text = text
    .replace(/\[\s*\.\s*\]/g, '.')
    .replace(/\(\s*\.\s*\)/g, '.')
    .replace(/\{\s*\.\s*\}/g, '.')
    .replace(/\[\s*dot\s*\]/gi, '.')
    .replace(/\(\s*dot\s*\)/gi, '.')
    .replace(/\{\s*dot\s*\}/gi, '.')
    .replace(/\s+dot\s+/gi, '.')

  // Protocol colon/slash variants, then hxxp.
  text = text
    .replace(/\[\s*:\s*\]\s*\/\s*\//g, '://')
    .replace(/\(\s*:\s*\)\s*\/\s*\//g, '://')
    .replace(/\[\s*:\s*\/\s*\/\s*\]/g, '://')
    .replace(/\[\s*:\s*\]/g, ':')
    .replace(/\[\s*\/\s*\]/g, '/')
    .replace(/h\s*x\s*x\s*p(s?)\s*[:]/gi, (_m, secure) => `http${secure ? 's' : ''}:`)
    .replace(/hxxp(s?):\/\//gi, (_m, secure) => `http${secure ? 's' : ''}://`)
    .replace(/\[\s*@\s*\]|\(\s*at\s*\)/gi, '@')
    .replace(/\[\s*\.\s*\]/g, '.')

  // Collapse whitespace around dots ("evil . com", "1 . 2 . 3 . 4") — refang
  // is only applied to candidate indicator tokens, never prose.
  text = text.replace(/\s*\.\s*/g, '.')

  // Cleanup pass: strip wrapper/punctuation characters that only became
  // trailing after protocol replacement (e.g. "<hxxp://x>"). IPv6/CIDR values
  // keep their colons intact.
  text = text.trim()
  const ipv6Tail = /^[0-9a-fA-F:.]+(?:\/\d{1,3})?$/.test(text) && text.includes(':')
  const trailingRe = ipv6Tail ? /[\s"'`"''<>)\]},;]+$/ : /[\s"'`"''<>)\]},;:]+$/
  const leadingRe = ipv6Tail ? /^[\s"`'<>(\[{}]+/ : /^[.,;:!?'"`"''<>(\[{}]+/
  for (let i = 0; i < 3; i += 1) {
    const before = text
    text = text.replace(trailingRe, '')
    text = text.replace(leadingRe, '')
    if (text === before) break
  }
  return text
}

/**
 * Defang a canonical indicator for safe display in chat/HTML/markdown.
 * IPs, domains and URLs get their dots bracketed and the HTTP scheme hxxp-ed;
 * hashes, CVEs and CIDR networks are returned with only dots bracketed.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function defang(value) {
  if (typeof value !== 'string' || value === '') return typeof value === 'string' ? value : ''
  return value
    .replace(/^https/i, 'hxxps')
    .replace(/^http/i, 'hxxp')
    .replace(/\./g, '[.]')
}

/* ------------------------------------------------------------------ IPv4 */

/**
 * Parse a strict dotted-quad IPv4 address (no leading zeros, no shorthand).
 * @param {string} text
 * @returns {number[]|null}
 */
export function parseIPv4(text) {
  if (typeof text !== 'string') return null
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)
  if (!match) return null
  const octets = []
  for (let i = 1; i <= 4; i += 1) {
    const raw = match[i]
    // Reject leading zeros: "01" is historically interpreted as octal by
    // several network stacks and is a common obfuscation trick.
    if (raw.length > 1 && raw.startsWith('0')) return null
    const value = Number(raw)
    if (value < 0 || value > 255) return null
    octets.push(value)
  }
  return octets
}

export function ipv4ToInt(text) {
  const octets = parseIPv4(text)
  if (!octets) return null
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0
}

export function intToIPv4(value) {
  const n = Number(value) >>> 0
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
}

export function canonicalizeIPv4(raw) {
  const text = refang(raw)
  const octets = parseIPv4(text)
  if (!octets) return null
  // Cross-check with Node's parser (defence in depth against parser drift).
  if (isIP(text) !== 4) return null
  return octets.join('.')
}

/* ------------------------------------------------------------------ IPv6 */

/**
 * Parse an IPv6 address into 8 16-bit groups.
 * Accepts `::` compression and an embedded dotted-quad tail. Rejects zone
 * identifiers, whitespace, brackets and IPv4-mapped shorthand that is not a
 * real IPv6 literal.
 * @param {string} text
 * @returns {number[]|null}
 */
export function parseIPv6(text) {
  if (typeof text !== 'string') return null
  if (!text || text.includes('%') || text.includes(' ') || text.includes('/')) return null
  if (!/^[0-9a-f:.]+$/i.test(text)) return null

  const halves = text.split('::')
  if (halves.length > 2) return null
  const parsePart = (part) => {
    if (part === '') return []
    const segments = part.split(':')
    const groups = []
    for (let i = 0; i < segments.length; i += 1) {
      const segment = segments[i]
      if (segment === '') return null
      if (segment.includes('.')) {
        if (i !== segments.length - 1) return null
        const octets = parseIPv4(segment)
        if (!octets) return null
        groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3])
        continue
      }
      if (!/^[0-9a-f]{1,4}$/i.test(segment)) return null
      groups.push(parseInt(segment, 16))
    }
    return groups
  }

  const left = parsePart(halves[0])
  if (!left) return null
  const right = halves.length === 2 ? parsePart(halves[1]) : []
  if (!right) return null

  if (halves.length === 1) {
    if (left.length !== 8) return null
    return left
  }
  if (left.length + right.length > 7) return null
  const missing = 8 - left.length - right.length
  return [...left, ...new Array(missing).fill(0), ...right]
}

/**
 * Serialize 8 groups per RFC 5952: lowercase, no leading zeros, longest run of
 * zero groups compressed (leftmost wins), IPv4-mapped addresses use the mixed
 * dotted form.
 * @param {number[]} groups
 * @returns {string}
 */
export function formatIPv6(groups) {
  // IPv4-mapped ::ffff:0:0/96 -> ::ffff:a.b.c.d
  const mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  if (mapped) {
    return `::ffff:${(groups[6] >> 8) & 255}.${groups[6] & 255}.${(groups[7] >> 8) & 255}.${groups[7] & 255}`
  }

  let bestStart = -1
  let bestLength = 0
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i += 1
      continue
    }
    let end = i
    while (end < 8 && groups[end] === 0) end += 1
    const length = end - i
    if (length > bestLength && length >= 2) {
      bestStart = i
      bestLength = length
    }
    i = end
  }

  const hex = groups.map((group) => group.toString(16))
  if (bestStart === -1) return hex.join(':')
  const head = hex.slice(0, bestStart).join(':')
  const tail = hex.slice(bestStart + bestLength).join(':')
  if (!head && !tail) return '::'
  if (!head) return `::${tail}`
  if (!tail) return `${head}::`
  return `${head}::${tail}`
}

export function canonicalizeIPv6(raw) {
  const text = refang(raw)
  // Strip surrounding brackets used in URLs ([::1]).
  const unwrapped = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text
  const groups = parseIPv6(unwrapped)
  if (!groups) return null
  if (isIP(unwrapped) !== 6) return null
  return formatIPv6(groups)
}

/* ---------------------------------------------------------------- domain */

/**
 * Validate a single DNS label (ASCII/punycode only, no underscore).
 * @param {string} label
 */
function isValidLabel(label) {
  if (!label || label.length > 63) return false
  return LABEL_RE.test(label)
}

/** Convert an internationalized hostname to ASCII/punycode via WHATWG URL. */
function toAsciiHostname(text) {
  try {
    const url = new URL(`http://${text}`)
    return url.hostname
  } catch {
    return null
  }
}

/**
 * Canonicalize a domain/hostname: lowercase, punycode, strip trailing dot and
 * wildcard prefix, require at least two labels and a known public suffix.
 * @param {unknown} raw
 * @returns {string|null}
 */
export function canonicalizeDomain(raw) {
  let text = refang(raw).toLowerCase()
  if (!text) return null
  // Tolerate common list decorations: "*.evil.example", "www[.]evil[.]com".
  text = text.replace(/^\*\./, '').replace(/^\.+/, '').replace(/\.+$/, '')
  // A hostname must not carry a scheme, path, port, userinfo or query.
  if (/[\s/\\@:?#%]/.test(text)) return null
  // A bare IP literal is never a domain.
  if (isIP(text)) return null

  if (/[^\x00-\x7f]/.test(text)) {
    const ascii = toAsciiHostname(text)
    if (!ascii) return null
    text = ascii.toLowerCase()
  }
  if (text.length > DOMAIN_MAX_LENGTH) return null
  const labels = text.split('.')
  if (labels.length < 2) return null
  if (!labels.every(isValidLabel)) return null

  const tld = labels[labels.length - 1]
  // Punycode TLDs are valid; plain ASCII TLD validation goes through tldts.
  const parsed = parseTld(text, { allowPrivateDomains: true, validateHostname: true })
  if (!parsed || parsed.publicSuffix === null) {
    // Allow explicitly special-use TLDs that tldts may not recognise as ICANN.
    if (SPECIAL_TLDS.has(tld)) return text
    return null
  }
  if (parsed.isIp) return null
  if (!parsed.isIcann && !parsed.isPrivate && !SPECIAL_TLDS.has(tld)) return null
  return text
}

/* ------------------------------------------------------------------- URL */

/**
 * Canonicalize an absolute http(s) URL:
 *  - refang and strip surrounding whitespace
 *  - lowercase scheme + host, punycode IDN hosts
 *  - drop default ports, fragments and URL credentials
 *  - validate the hostname as an IP literal or domain
 *
 * @param {unknown} raw
 * @returns {string|null}
 */
export function canonicalizeUrl(raw) {
  let text = refang(raw).trim()
  if (!text) return null
  // Some feeds omit the scheme for web URLs; require an explicit scheme here
  // (URL + scheme-relative values would be ambiguous).
  if (!/^https?:\/\//i.test(text)) return null
  if (/\s/.test(text)) return null
  if (text.length > URL_MAX_LENGTH) return null

  let url
  try {
    url = new URL(text)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (url.username || url.password) return null
  const host = url.hostname
  if (!host) return null

  let canonicalHost
  if (host.startsWith('[') && host.endsWith(']')) {
    canonicalHost = canonicalizeIPv6(host.slice(1, -1))
    if (!canonicalHost) return null
    canonicalHost = `[${canonicalHost}]`
  } else if (isIP(host)) {
    canonicalHost =
      isIP(host) === 4 ? canonicalizeIPv4(host) : canonicalizeIPv6(host)
    if (!canonicalHost) return null
  } else {
    canonicalHost = canonicalizeDomain(host)
    if (!canonicalHost) return null
  }

  // WHATWG URL already lowercases hostnames and normalizes percent escapes,
  // drops default ports and resolves dot segments.
  url.hash = ''
  url.hostname = canonicalHost
  const isBracketed = canonicalHost.startsWith('[')
  if (!isBracketed && url.hostname.startsWith('[')) {
    // Node's URL setter may keep brackets for IPv6 hosts; nothing else to do.
  }
  let output = url.toString()
  // URL#toString always appends "/" for an empty path; keep that canonical.
  // Remove a dangling "?" produced by an empty query string.
  output = output.replace(/\?$/, '')
  if (output.length > URL_MAX_LENGTH) return null
  return output
}

/* ------------------------------------------------------------------ hash */

/**
 * Canonicalize a file hash. Accepts optional `md5:`/`sha1:`/`sha256:` prefix
 * and mixed case; rejects non-hex and wrong lengths.
 * @param {unknown} raw
 * @param {'md5'|'sha1'|'sha256'|undefined} [typeHint]
 * @returns {string|null}
 */
export function canonicalizeHash(raw, typeHint) {
  let text = refang(raw).toLowerCase().trim()
  if (!text) return null
  const prefixMatch = /^(md5|sha1|sha256)\s*[:=]\s*/.exec(text)
  const prefix = prefixMatch ? prefixMatch[1] : null
  if (prefixMatch) text = text.slice(prefixMatch[0].length)
  if (!HASH_RE.test(text)) return null
  if (prefix && text.length !== HASH_LENGTHS[prefix]) return null
  if (typeHint && HASH_LENGTHS[typeHint] && text.length !== HASH_LENGTHS[typeHint]) return null
  const byLength = Object.entries(HASH_LENGTHS).find(([, length]) => length === text.length)
  if (!byLength) return null
  if (!typeHint) {
    // "sha1"/"sha256" are unambiguous by length; a 32-char hex string is md5.
    return text
  }
  if (byLength[0] !== typeHint) return null
  return text
}

/** Infer the hash type from a canonical hash length. */
export function hashTypeOf(value) {
  if (typeof value !== 'string') return null
  for (const [type, length] of Object.entries(HASH_LENGTHS)) {
    if (value.length === length) return type
  }
  return null
}

/* ------------------------------------------------------------------ CVE */

/**
 * Canonicalize a CVE identifier (`CVE-2024-12345`). Rejects impossible years
 * and identifiers outside 4-7 digits.
 * @param {unknown} raw
 * @param {{maxYear?: number}} [options]
 * @returns {string|null}
 */
export function canonicalizeCve(raw, options = {}) {
  const text = refang(raw).toUpperCase()
  const match = CVE_RE.exec(text)
  if (!match) return null
  const year = Number(match[1])
  const id = match[2]
  const maxYear = options.maxYear ?? new Date().getUTCFullYear() + 1
  if (year < 1999 || year > maxYear) return null
  if (/^0+$/.test(id)) return null
  return `CVE-${match[1]}-${id}`
}

/* ----------------------------------------------------------------- CIDR */

/**
 * Parse an IPv4/IPv6 CIDR into `{version, network (bigint), prefix}`.
 * Requires a prefix and a valid literal on both sides.
 * @param {string} raw
 * @returns {{version: 4|6, network: bigint, prefix: number, hostBits: bigint}|null}
 */
export function parseCidr(raw) {
  const text = refang(raw)
  const match = /^(.+)\/(\d{1,3})$/.exec(text)
  if (!match) return null
  const address = match[1]
  const prefix = Number(match[2])
  if (!Number.isInteger(prefix)) return null
  const version = isIP(address)
  const bits = version === 4 ? 32 : version === 6 ? 128 : 0
  if (!bits || prefix < 0 || prefix > bits) return null

  if (version === 4) {
    const ipv4 = canonicalizeIPv4(address)
    if (!ipv4) return null
    const int = ipv4ToInt(ipv4)
    if (int === null) return null
    const hostBits = BigInt(32 - prefix)
    const mask = ((1n << 32n) - 1n) ^ ((1n << hostBits) - 1n)
    return { version: 4, network: BigInt(int) & mask, prefix, hostBits }
  }
  const ipv6 = canonicalizeIPv6(address)
  if (!ipv6) return null
  const groups = parseIPv6(ipv6)
  if (!groups) return null
  let network = 0n
  for (const group of groups) network = (network << 16n) | BigInt(group)
  const hostBits = BigInt(128 - prefix)
  const mask = ((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n)
  return { version: 6, network: network & mask, prefix, hostBits }
}

function bigIntToIPv6(value) {
  const groups = []
  let rest = value
  for (let i = 0; i < 8; i += 1) {
    groups.unshift(Number(rest & 0xffffn))
    rest >>= 16n
  }
  return formatIPv6(groups)
}

/**
 * Canonicalize a CIDR block by masking host bits (`1.2.3.4/24` -> `1.2.3.0/24`).
 * @param {unknown} raw
 * @returns {string|null}
 */
export function canonicalizeCidr(raw) {
  const parsed = parseCidr(raw)
  if (!parsed) return null
  if (parsed.version === 4) return `${intToIPv4(parsed.network)}/${parsed.prefix}`
  return `${bigIntToIPv6(parsed.network)}/${parsed.prefix}`
}

/* ---------------------------------------------------------------- unified */

/**
 * Canonicalize a value for an explicitly known type.
 * @param {string} type
 * @param {unknown} raw
 * @returns {string|null}
 */
export function canonicalizeValue(type, raw) {
  switch (type) {
    case 'ipv4':
      return canonicalizeIPv4(raw)
    case 'ipv6':
      return canonicalizeIPv6(raw)
    case 'domain':
      return canonicalizeDomain(raw)
    case 'url':
      return canonicalizeUrl(raw)
    case 'md5':
    case 'sha1':
    case 'sha256':
      return canonicalizeHash(raw, type)
    case 'cve':
      return canonicalizeCve(raw)
    case 'cidr':
      return canonicalizeCidr(raw)
    default:
      return null
  }
}

/**
 * Normalize a value with a type hint. Returns a result object instead of
 * throwing so callers can aggregate drop reasons.
 * @param {string} type
 * @param {unknown} raw
 * @returns {{ok: boolean, type: string|null, value: string|null, reason?: string}}
 */
export function normalizeValue(type, raw) {
  if (!IOC_TYPES.includes(type)) {
    return { ok: false, type: null, value: null, reason: `unknown-type:${String(type)}` }
  }
  let value = null
  try {
    value = canonicalizeValue(type, raw)
  } catch {
    value = null
  }
  if (!value) {
    return { ok: false, type, value: null, reason: `malformed-${type}` }
  }
  const hashType = HASH_TYPES.includes(type) ? type : null
  if (hashType && hashTypeOf(value) !== hashType) {
    return { ok: false, type, value: null, reason: `malformed-${type}` }
  }
  return { ok: true, type, value }
}

/**
 * Guess the indicator type of a raw (possibly defanged) value.
 * Confidence is 0-100; callers may require a minimum (the builder defaults to
 * 60 because type hints are advisory and false positives are expensive).
 * @param {unknown} raw
 * @returns {{type: string|null, value: string|null, confidence: number, reason?: string}}
 */
export function detectType(raw) {
  if (typeof raw !== 'string') return { type: null, value: null, confidence: 0, reason: 'not-a-string' }
  const text = refang(raw)
  if (!text) return { type: null, value: null, confidence: 0, reason: 'empty' }
  const defanged = raw !== text

  // Order matters: URL before domain (contains dots), CIDR before plain IP.
  if (/^https?:\/\//i.test(text)) {
    const value = canonicalizeUrl(text)
    if (value) return { type: 'url', value, confidence: defanged ? 97 : 96 }
    return { type: null, value: null, confidence: 20, reason: 'malformed-url' }
  }

  if (CVE_RE.test(text)) {
    const value = canonicalizeCve(text)
    if (value) return { type: 'cve', value, confidence: 99 }
    return { type: null, value: null, confidence: 25, reason: 'malformed-cve' }
  }

  const prefixedHash = /^(md5|sha1|sha256)\s*[:=]\s*[a-f0-9]+$/i.test(text)
  const hash = canonicalizeHash(text)
  if (hash) {
    return { type: hashTypeOf(hash), value: hash, confidence: prefixedHash ? 99 : 94 }
  }

  if (text.includes('/')) {
    const cidr = canonicalizeCidr(text)
    if (cidr) return { type: 'cidr', value: cidr, confidence: 97 }
  }

  if (isIP(text) === 4) {
    const value = canonicalizeIPv4(text)
    if (value) return { type: 'ipv4', value, confidence: 99 }
  }
  if (isIP(text) === 6 || text.includes(':')) {
    const value = canonicalizeIPv6(text)
    if (value) return { type: 'ipv6', value, confidence: 99 }
  }

  const domain = canonicalizeDomain(text)
  if (domain) {
    const multiLabel = domain.split('.').length >= 2
    return {
      type: 'domain',
      value: domain,
      confidence: multiLabel ? (defanged ? 90 : 86) : 55,
    }
  }

  return { type: null, value: null, confidence: 0, reason: 'unrecognized' }
}
