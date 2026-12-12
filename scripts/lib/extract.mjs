/**
 * IOC extraction and normalization helpers shared by every crawler parser.
 *
 * The crawler stage deliberately keeps this module free of I/O: parsers pass
 * text in and receive plain objects out, which makes it cheap to unit test and
 * safe to reuse from the article-extraction pipeline.
 *
 * Responsibilities:
 *  - defanging / refanging (`hxxp`, `[.]`, `[:]`, full-width punctuation, …),
 *  - indicator detection for IPv4, IPv6, domains, URLs, MD5/SHA1/SHA256, CVEs
 *    and IPv4 CIDR ranges,
 *  - public-address filtering (private, reserved, bogon, documentation ranges),
 *  - obvious false-positive suppression (file extensions, software versions,
 *    email addresses, benign infrastructure domains, placeholder domains),
 *  - lightweight context classification: threat categories, tags, malware
 *    family and CVE identifiers from surrounding article text.
 *
 * The pipeline re-validates and re-normalizes everything, so this layer only
 * has to be good enough to keep the raw observation stream clean.
 */

import { domainToASCII } from 'node:url'
import { isIP } from 'node:net'
import { parse as parseDomain } from 'tldts'

/* -------------------------------------------------------------------------- */
/* Defanging                                                                  */
/* -------------------------------------------------------------------------- */

/**
 * Replace common defanged forms with their canonical characters. Applied to a
 * whole text block before running any detection regex.
 *
 * @param {string} text
 * @returns {string}
 */
export function refang(text) {
  if (typeof text !== 'string' || text.length === 0) return ''
  let out = text
  // Unicode compatibility normalization first: full-width punctuation, digits
  // and colons become their ASCII equivalents.
  out = out.normalize('NFKC')
  // Protocol variants (`hxxp`, `hXXps`, `hzzp`, `fxp` are all common).
  out = out.replace(/\bh(?:xx|zz)p(s?)(?=[:[])/gi, 'http$1')
  out = out.replace(/\bfxp(s?)(?=[:[])/gi, 'http$1')
  // CJK full stops are commonly used as domain separators in Chinese content.
  out = out.replace(/[。．｡]/g, '.')
  // Bracketed separators, including their full-width and parenthesis variants.
  out = out.replace(/\[\.\]|\(\.\)|\{\.\}|<\.>|\[dot\]|\(dot\)|\{dot\}|\[DOT\]|\(DOT\)/g, '.')
  out = out.replace(/\[:\/\/\]|\(:\/\/\)|\{:\/\/\}|\[:\/\/\]/g, '://')
  out = out.replace(/\[:\]|\(:\)|\{:\}/g, ':')
  out = out.replace(/\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\[AT\]|\(AT\)/g, '@')
  out = out.replace(/\[\\?\/\\?\/\]/g, '//')
  // Backtick/space separated dots used by some markdown lists: `evil[.]com`.
  out = out.replace(/\[\s*\.\s*\]/g, '.')
  return out
}

/**
 * Produce a display-safe defanged representation of a normalized indicator.
 *
 * @param {string} value
 * @returns {string}
 */
export function defangValue(value) {
  if (typeof value !== 'string' || value.length === 0) return ''
  return value
    .replace(/^https:\/\//i, 'hxxps[://]')
    .replace(/^http:\/\//i, 'hxxp[://]')
    .replace(/^ftp:\/\//i, 'fxp[://]')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]')
    .replace(/(^|[^:]):(\d+)$/, '$1[:]$2')
}

/* -------------------------------------------------------------------------- */
/* Address filtering                                                          */
/* -------------------------------------------------------------------------- */

/** IPv4 ranges that can never be a public indicator (bogons + doc ranges). */
const IPV4_BLOCKED = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]

/** Parse a dotted-quad into an unsigned 32-bit integer, or `null`. */
function ipv4ToInt(ip) {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const octet = Number(part)
    if (octet > 255) return null
    // Reject leading zeros (ambiguous / octal-ish forms).
    if (part.length > 1 && part.startsWith('0')) return null
    value = value * 256 + octet
  }
  return value >>> 0
}

/** @param {string} ip dotted-quad */
export function isPublicIpv4(ip) {
  const value = ipv4ToInt(ip)
  if (value === null) return false
  for (const [network, prefix] of IPV4_BLOCKED) {
    const net = ipv4ToInt(network)
    if (net === null) continue
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
    if ((value & mask) === (net & mask)) return false
  }
  return true
}

/** @param {string} cidr e.g. `1.2.3.0/24` */
export function isPublicIpv4Cidr(cidr) {
  const [network, prefixText] = String(cidr).split('/')
  if (!network || prefixText === undefined) return false
  const prefix = Number(prefixText)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
  const value = ipv4ToInt(network)
  if (value === null) return false
  // The address must be a sane network base (host bits are ignored by the
  // pipeline, but a public prefix is required for the range to be useful).
  return isPublicIpv4(network)
}

/**
 * IPv6 bogon filter. Uses `net.isIP` for syntax and a short list of special
 * prefixes that never appear as public threat infrastructure.
 *
 * @param {string} ip
 */
export function isPublicIpv6(ip) {
  if (isIP(ip) !== 6) return false
  const normalized = ip.toLowerCase()
  if (normalized === '::' || normalized === '::1') return false
  // IPv4-mapped addresses are handled by the IPv4 extractor when possible.
  if (/^::ffff:\d+\.\d+\.\d+\.\d+$/.test(normalized)) return isPublicIpv4(normalized.slice(7))
  // Unique local (fc00::/7), link local (fe80::/10), multicast (ff00::/8),
  // documentation (2001:db8::/32), discard (100::/64), ORCHID (2001:10::/28).
  if (/^f[cd][0-9a-f]{2}:/.test(normalized)) return false
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return false
  if (/^ff[0-9a-f]{2}:/.test(normalized)) return false
  if (/^2001:0?db8:/.test(normalized)) return false
  if (/^100::/.test(normalized)) return false
  if (/^2001:0?10:/.test(normalized)) return false
  return true
}

/** Whether an address literal (v4 or v6) is a usable public indicator. */
export function isPublicIp(ip) {
  const version = isIP(ip)
  if (version === 4) return isPublicIpv4(ip)
  if (version === 6) return isPublicIpv6(ip)
  return false
}

/* -------------------------------------------------------------------------- */
/* Domain validation                                                          */
/* -------------------------------------------------------------------------- */

/**
 * File-extension style suffixes (`.pdf`, `.json`, `.php`, …). A handful are also
 * real IANA ccTLDs (`.md` Moldova, `.py` Paraguay, `.pl` Poland, `.sh` Saint
 * Helena, `.so` Somalia, `.rb` not a TLD, …); those must be extracted as
 * domains, so membership is validated against tldts before rejection. Pure
 * file extensions such as `.exe`, `.dll`, `.jpg` are still filtered.
 */
const FILE_EXT_TLDS = new Set(
  (
    'md py json php html htm js ts txt exe dll png jpg jpeg gif svg css xml yml yaml csv ' +
    'gz tgz tar rar 7z bat cmd ps1 vbs jar war class cpp hpp rb pl java kt swift lock ' +
    'conf bak tmp dat bin so dylib iso img doc docx xls xlsx ppt pptx pdf msi apk deb ' +
    'rpm dmg pkg out log ini'
  ).split(' '),
)

/** Domains belonging to major benign infrastructure — filtered from context. */
export const BENIGN_DOMAINS = new Set([
  'google.com',
  'googleapis.com',
  'gstatic.com',
  'youtube.com',
  'microsoft.com',
  'office.com',
  'office365.com',
  'live.com',
  'msn.com',
  'bing.com',
  'windows.com',
  'windowsupdate.com',
  'azure.com',
  'microsoftonline.com',
  'apple.com',
  'icloud.com',
  'amazon.com',
  'amazonaws.com',
  'cloudfront.net',
  'github.com',
  'githubusercontent.com',
  'github.io',
  'gitlab.com',
  'mozilla.org',
  'cloudflare.com',
  'akamai.net',
  'akamaized.net',
  'fastly.net',
  'facebook.com',
  'fbcdn.net',
  'twitter.com',
  'x.com',
  'linkedin.com',
  'instagram.com',
  'wikipedia.org',
  'wikimedia.org',
  'adobe.com',
  'oracle.com',
  'ibm.com',
  'cisco.com',
  'vmware.com',
  'juniper.net',
  'fortinet.com',
  'paloaltonetworks.com',
  'sophos.com',
  'kaspersky.com',
  'trendmicro.com',
  'mcafee.com',
  'symantec.com',
  'eset.com',
  'avast.com',
  'bitdefender.com',
  'fireeye.com',
  'mandiant.com',
  'crowdstrike.com',
  'sentinelone.com',
  'recordedfuture.com',
  'virustotal.com',
  'alienvault.com',
  'abuse.ch',
  'spamhaus.org',
  'sans.org',
  'isc.sans.edu',
  'cisa.gov',
  'nist.gov',
  'gov.uk',
  'europa.eu',
  'ietf.org',
  'rfc-editor.org',
  'w3.org',
  'python.org',
  'npmjs.com',
  'nodejs.org',
  'php.net',
  'apache.org',
  'nginx.org',
  'docker.com',
  'kubernetes.io',
  'redhat.com',
  'ubuntu.com',
  'debian.org',
  'centos.org',
  'fedoraproject.org',
  'openssl.org',
  'openai.com',
  'anthropic.com',
])

/** Placeholder / test domains that are never real indicators. */
const PLACEHOLDER_DOMAINS = new Set([
  'example.com',
  'example.net',
  'example.org',
  'test.com',
  'domain.com',
  'yourdomain.com',
  'mydomain.com',
  'sample.com',
  'website.com',
  'company.com',
  'localhost',
  'localhost.localdomain',
  'invalid',
  'test',
  'local',
])

const HOST_LABEL_RE = /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u

/** Cache of suffix -> IANA-root membership for file-extension-like TLDs. */
const realTldCache = new Map()

/**
 * True when the suffix is a real IANA TLD (`.pl`, `.md`, `.py`, `.sh`, `.so`, …).
 * File-extension filtering must never reject real ccTLDs.
 * @param {string} tld lowercase suffix
 */
function isRealIanaTld(tld) {
  if (realTldCache.has(tld)) return realTldCache.get(tld)
  let real = false
  try {
    real = Boolean(parseDomain(`probe.${tld}`, { allowPrivateDomains: false, allowSpecialUseDomain: false })?.isIcann)
  } catch {
    real = false
  }
  realTldCache.set(tld, real)
  return real
}

/**
 * Validate a candidate domain already stripped of scheme/path/port.
 *
 * @param {string} domain
 * @param {{ allowBenign?: boolean }} [options]
 * @returns {string|null} normalized (lowercase, punycode) domain or null
 */
export function normalizeDomain(domain, options = {}) {
  if (typeof domain !== 'string') return null
  let host = domain.trim().replace(/^\.+|\.+$/g, '')
  if (host.length === 0 || host.length > 253) return null
  host = host.toLowerCase()
  if (PLACEHOLDER_DOMAINS.has(host)) return null
  if (!options.allowBenign && BENIGN_DOMAINS.has(host)) return null
  // IPv4 literals are not domains.
  if (isIP(host) !== 0) return null
  // Punycode/unicode: reject anything that is not a valid hostname after ASCII
  // conversion. `domainToASCII` also validates label structure.
  const ascii = domainToASCII(host)
  if (!ascii || ascii.length === 0 || ascii.length > 253) return null
  if (!ascii.includes('.')) return null
  const labels = ascii.split('.')
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return null
    if (!HOST_LABEL_RE.test(label)) return null
    if (label.startsWith('-') || label.endsWith('-')) return null
  }
  const tld = labels[labels.length - 1]
  if (!tld || tld.length < 2 || /^\d+$/.test(tld)) return null
  if (FILE_EXT_TLDS.has(tld) && !isRealIanaTld(tld)) return null
  // Reserved/documentation domains and their subdomains are never indicators.
  for (const placeholder of PLACEHOLDER_DOMAINS) {
    if (ascii === placeholder || ascii.endsWith(`.${placeholder}`)) return null
  }
  const parsed = parseDomain(ascii, { allowPrivateDomains: false, allowSpecialUseDomain: false })
  // `isIcann` is false for unknown/private suffixes (`foo.zzz`, `a.local`).
  if (!parsed?.isIcann) return null
  return ascii
}

/* -------------------------------------------------------------------------- */
/* Indicator normalization                                                    */
/* -------------------------------------------------------------------------- */

const CVE_RE = /\bCVE-(\d{4})-(\d{4,7})\b/gi
const HASH_RE = {
  sha256: /(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])/g,
  sha1: /(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])/g,
  md5: /(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])/g,
}
const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g
const IPV4_CIDR_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}(?!\d)/g
// Candidate IPv6 literals: any run of hex digits/colons that contains at
// least one colon. `net.isIP` performs the real validation, which keeps MAC
// addresses, clock times and similar colon-separated tokens out.
const IPV6_RE = /(?<![\w:.])(?=[0-9a-fA-F:]*:)[0-9a-fA-F:]{2,45}(?![\w:.])/g
const URL_RE = /\bhttps?:\/\/[^\s<>"'`\u3000]+/gi
const DOMAIN_RE = /(?<![\w@\u2014-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+[\p{L}]{2,63}(?![\p{L}\p{N}-])/gu
const EMAIL_RE = /\b[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,63}\b/gu

/** Normalize a CVE identifier to upper case. */
export function normalizeCve(value) {
  const match = /^(?:CVE-)?(\d{4})-(\d{4,7})$/i.exec(String(value).trim())
  return match ? `CVE-${match[1]}-${match[2]}` : null
}

/** Normalize an IPv4 literal (no leading zeros, dot-decimal). */
export function normalizeIpv4(value) {
  const ip = String(value).trim()
  return ipv4ToInt(ip) === null ? null : ip
}

/** Normalize an IPv6 literal using Node's own canonical rendering. */
export function normalizeIpv6(value) {
  const ip = String(value).trim().replace(/^\[|\]$/g, '')
  return isIP(ip) === 6 ? ip.toLowerCase() : null
}

/**
 * Normalize a URL: strip fragments and default ports, lowercase the host and
 * refang the input first. Only `http`/`https` URLs are accepted.
 *
 * @param {string} raw
 * @returns {string|null}
 */
export function normalizeUrl(raw) {
  if (typeof raw !== 'string') return null
  const refanged = refang(raw).trim()
  if (/^hxxp/i.test(refanged)) return null
  let url
  try {
    url = new URL(refanged)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (!url.hostname) return null
  if (url.username || url.password) return null
  const host = url.hostname.replace(/^\[|\]$/g, '')
  const hostIsIp = isIP(host) !== 0
  if (hostIsIp) {
    if (!isPublicIp(host)) return null
  } else {
    const domain = normalizeDomain(host)
    if (!domain) return null
    url.hostname = domain
  }
  url.hash = ''
  if ((url.protocol === 'http:' && url.port === '80') || (url.protocol === 'https:' && url.port === '443')) {
    url.port = ''
  }
  let rendered = url.toString()
  if (rendered.length > 2048) return null
  return rendered
}

/**
 * Detect the indicator type of a raw value. Defangs and trims first.
 *
 * @param {string} raw
 * @returns {'ipv4'|'ipv6'|'domain'|'url'|'md5'|'sha1'|'sha256'|'cve'|'cidr'|null}
 */
export function detectType(raw) {
  if (typeof raw !== 'string') return null
  const value = refang(raw).trim()
  if (value.length === 0) return null
  if (URL_RE.test(value)) {
    URL_RE.lastIndex = 0
    // Only treat it as a URL when the whole value is one.
    if (/^https?:\/\/\S+$/i.test(value)) return 'url'
  }
  URL_RE.lastIndex = 0
  if (/^CVE-\d{4}-\d{4,7}$/i.test(value)) return 'cve'
  if (/^(?:[0-9a-fA-F]{64})$/.test(value)) return 'sha256'
  if (/^(?:[0-9a-fA-F]{40})$/.test(value)) return 'sha1'
  if (/^(?:[0-9a-fA-F]{32})$/.test(value)) return 'md5'
  if (/^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(value)) return 'cidr'
  if (isIP(value) === 4) return 'ipv4'
  if (isIP(value) === 6) return 'ipv6'
  if (normalizeDomain(value, { allowBenign: true })) return 'domain'
  return null
}

/**
 * Normalize one value into `{ value, type }`, or return `null` when the value
 * is not a valid public indicator.
 *
 * @param {string} raw
 * @param {{ type?: string, allowBenign?: boolean }} [options]
 * @returns {{ value: string, type: string }|null}
 */
export function normalizeValue(raw, options = {}) {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (trimmed.length === 0 || trimmed.length > 4096) return null
  const detected = options.type && options.type !== 'auto' ? options.type : detectType(trimmed)
  switch (detected) {
    case 'ipv4': {
      const value = normalizeIpv4(refang(trimmed))
      return value && isPublicIpv4(value) ? { value, type: 'ipv4' } : null
    }
    case 'ipv6': {
      const value = normalizeIpv6(refang(trimmed))
      return value && isPublicIpv6(value) ? { value, type: 'ipv6' } : null
    }
    case 'cidr': {
      const refanged = refang(trimmed)
      if (!/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(refanged)) return null
      return isPublicIpv4Cidr(refanged) ? { value: refanged, type: 'cidr' } : null
    }
    case 'domain': {
      const value = normalizeDomain(refang(trimmed), { allowBenign: options.allowBenign })
      return value ? { value, type: 'domain' } : null
    }
    case 'url': {
      const value = normalizeUrl(refang(trimmed))
      return value ? { value, type: 'url' } : null
    }
    case 'md5':
    case 'sha1':
    case 'sha256': {
      const value = refang(trimmed).toLowerCase()
      return new RegExp(`^[0-9a-f]{${detected === 'md5' ? 32 : detected === 'sha1' ? 40 : 64}}$`).test(value)
        ? { value, type: detected }
        : null
    }
    case 'cve': {
      const value = normalizeCve(refang(trimmed))
      return value ? { value, type: 'cve' } : null
    }
    default:
      return null
  }
}

/** Strip trailing sentence punctuation (ASCII and CJK) from a URL/host match. */
function trimToken(token) {
  return token
    // CJK prose often runs straight into a URL without a space ("…可在
    // https://example.com/下载。"); a trailing non-ASCII run is never part of an
    // indicator we can use, so drop it. Percent-encoding it would invent an
    // IOC path that the source never published.
    .replace(/[^\x00-\x7F]+$/g, '')
    .replace(/[),.;:!?'"\]]+$/g, '')
    .replace(/^[('"[]+/g, '')
}

/**
 * Threat categories from the frozen data model (`src/types/ioc.ts`). Parsers
 * use this to turn source-level tags such as `c2` or `botnet` into categories.
 */
export const THREAT_CATEGORIES = new Set([
  'c2',
  'malware',
  'malware-distribution',
  'phishing',
  'botnet',
  'scanner',
  'spam',
  'tor',
  'proxy',
  'ransomware',
  'exploit',
  'apt',
  'bruteforce',
  'suspicious',
  'other',
])

/* -------------------------------------------------------------------------- */
/* Bulk extraction                                                            */
/* -------------------------------------------------------------------------- */

/**
 * Extract all indicators from a block of text.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {string[]} [options.types] limit extraction to these types
 * @param {boolean} [options.allowBenign] keep benign infrastructure domains
 * @param {boolean} [options.allowPrivate] keep private/bogon addresses
 * @param {number} [options.max] cap returned indicators (default 5000)
 * @returns {Array<{ value: string, type: string, defanged: string }>}
 */
export function extractIndicators(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) return []
  const { types, allowBenign = false, allowPrivate = false, max = 5000 } = options
  const want = types ? new Set(types) : null
  const keep = (type) => !want || want.has(type)
  const found = new Map()
  const add = (normalized, rawToken) => {
    if (!normalized || found.size >= max) return
    if (!keep(normalized.type)) return
    if (!found.has(normalized.value)) {
      found.set(normalized.value, {
        ...normalized,
        defanged: defangValue(normalized.value),
        raw: typeof rawToken === 'string' && rawToken.length > 0 ? rawToken : normalized.value,
      })
    }
  }

  const raw = refang(text)
  // Mask e-mail addresses so their domains are not reported as indicators.
  const masked = raw.replace(EMAIL_RE, (match) => ' '.repeat(match.length))

  // URLs first: their host/path tokens must not be re-extracted as bare
  // domains or IPs of a different type.
  const urlSpans = []
  for (const match of masked.matchAll(URL_RE)) {
    const token = trimToken(match[0])
    const normalized = normalizeValue(token, { type: 'url' })
    if (normalized) {
      add(normalized, token)
      urlSpans.push([match.index, match.index + match[0].length])
    }
  }
  const outside = (index) => !urlSpans.some(([start, end]) => index >= start && index < end)

  if (keep('cve')) {
    for (const match of masked.matchAll(CVE_RE)) add(normalizeValue(match[0], { type: 'cve' }), match[0])
  }

  if (keep('sha256') || keep('sha1') || keep('md5')) {
    for (const type of ['sha256', 'sha1', 'md5']) {
      if (!keep(type)) continue
      for (const match of masked.matchAll(HASH_RE[type])) add(normalizeValue(match[0], { type }), match[0])
    }
  }

  if (keep('cidr')) {
    for (const match of masked.matchAll(IPV4_CIDR_RE)) {
      if (!outside(match.index)) continue
      const normalized = normalizeValue(match[0], { type: 'cidr' })
      if (normalized && (allowPrivate || isPublicIpv4Cidr(normalized.value))) add(normalized, match[0])
    }
  }

  if (keep('ipv4')) {
    for (const match of masked.matchAll(IPV4_RE)) {
      if (!outside(match.index)) continue
      const normalized = normalizeValue(match[0], { type: 'ipv4' })
      if (normalized && (allowPrivate || isPublicIpv4(normalized.value))) add(normalized, match[0])
    }
  }

  if (keep('ipv6')) {
    for (const match of masked.matchAll(IPV6_RE)) {
      if (!outside(match.index)) continue
      const normalized = normalizeValue(match[0], { type: 'ipv6' })
      if (normalized && (allowPrivate || isPublicIpv6(normalized.value))) add(normalized, match[0])
    }
  }

  if (keep('domain')) {
    for (const match of masked.matchAll(DOMAIN_RE)) {
      if (!outside(match.index)) continue
      // Skip tokens that are part of a longer file path or e-mail-like string.
      const before = masked[match.index - 1]
      if (before === '/' || before === '@' || before === '\\') continue
      const normalized = normalizeValue(match[0], { type: 'domain', allowBenign })
      if (normalized) add(normalized, match[0])
    }
  }

  return [...found.values()]
}

/**
 * Convenience wrapper for line-oriented feeds: normalize one cell to a single
 * indicator. Returns `null` for non-indicators.
 *
 * @param {string} cell
 * @param {{ type?: string, allowBenign?: boolean }} [options]
 */
export function parseCell(cell, options = {}) {
  if (typeof cell !== 'string') return null
  const value = cell.trim()
  if (value.length === 0) return null
  if (/[\s,]/.test(value)) return null
  return normalizeValue(value, options)
}

/* -------------------------------------------------------------------------- */
/* Context classification                                                     */
/* -------------------------------------------------------------------------- */

/**
 * Keyword rules used to classify indicators from surrounding text. The order
 * matters: the first matching category for each pattern is added, and the
 * resulting set is de-duplicated. Patterns are deliberately conservative and
 * word-boundary anchored.
 */
const CATEGORY_RULES = [
  ['ransomware', /\b(?:ransomware|ransom note|ransom demand|file-?encrypt(?:or|ing)|extortion)\b/i],
  ['c2', /\b(?:c2|c&c|command[- ]and[- ]control|beacon(?:ing|s)?|implant|payload server|cnc)\b/i],
  ['phishing', /\b(?:phishing|phish(?:es|ing)?|credential[- ]?harvest\w*|fake login|smish\w*| scam(?:s|ming)?)\b/i],
  ['apt', /\b(?:apt[\s-]?\d{1,2}|advanced persistent threat|state[- ]sponsored|nation[- ]state|threat actor|espionage)\b/i],
  ['botnet', /\b(?:botnet|bot herder|booter|ddos[- ]for[- ]hire|mirai|gafgyt|bashlite)\b/i],
  ['malware-distribution', /\b(?:malware[- ]distribution|payload delivery|dropper|loader|malvertising|drive[- ]by|exploit kit|maldoc|maldocs)\b/i],
  ['malware', /\b(?:malware|trojan(?:s)?|backdoor|infostealer|stealer|spyware|rootkit|worm(?:s)?|keylogger|rat\b|remote access trojan|banking trojan)\b/i],
  ['bruteforce', /\b(?:brute[- ]?force|credential stuffing|password guessing|ssh attack|rdp attack)\b/i],
  ['scanner', /\b(?:scanner|scanning|mass scan|opportunistic scan|recon(?:naissance)?)\b/i],
  ['spam', /\b(?:spam(?:ming)?|junk mail|unsolicited bulk|spamhaus)\b/i],
  ['tor', /\b(?:tor\b|tor exit|onion|dark ?web|hidden service)\b/i],
  ['proxy', /\b(?:open proxy|socks proxy|http proxy|proxy list)\b/i],
  ['exploit', /\b(?:exploit(?:s|ed|ing)?|rce\b|remote code execution|zero[- ]day|0[- ]day|privilege escalation)\b/i],
]

/** Known malware family / tooling names commonly seen in public reports. */
const KNOWN_FAMILIES = [
  'Emotet', 'TrickBot', 'QakBot', 'Qbot', 'IcedID', 'BazarLoader', 'BumbleBee', 'Cobalt Strike',
  'Meterpreter', 'Metasploit', 'AsyncRAT', 'QuasarRAT', 'njRAT', 'Remcos', 'AgentTesla',
  'Formbook', 'XLoader', 'Raccoon', 'Vidar', 'Lumma', 'RedLine', 'RisePro', 'Aurora',
  'LockBit', 'BlackCat', 'ALPHV', 'Cl0p', 'Clop', 'Conti', 'Ryuk', 'REvil', 'Sodinokibi',
  'BlackBasta', 'Royal', 'Play', 'Akira', 'Hive', 'Maze', 'Egregor', 'Avaddon',
  'Mirai', 'Gafgyt', 'Bashlite', 'QSnatch', 'VPNFilter', 'Industroyer', 'Pipedream',
  'Stuxnet', 'Duqu', 'Flame', 'DarkSide', 'Nefilim', 'RagnarLocker', 'Zeppelin',
  'WannaCry', 'NotPetya', 'BadRabbit', 'Dridex', 'Ursnif', 'Gozi', 'Ramnit', 'Necurs',
  'GameOver', 'Zeus', 'SpyEye', 'Kelihos', 'Storm', 'Andromeda', 'Dorkbot', 'Necurs',
  'PlugX', 'ShadowPad', 'Gh0st', 'PoisonIvy', 'CobaltStrike', 'Sliver', 'Brute Ratel',
]

const FAMILY_PATTERNS = [
  /\b(?:dubbed|called|named|tracked as|attributed to|known as|aka)\s+["']?([A-Z][\w.-]{2,30})/g,
  /\b(?:family|variant|strain|campaign|malware|ransomware|trojan|loader|stealer|botnet)\s*(?:called|named|dubbed)?\s*[:=]?\s*["']?([A-Z][\w.-]{2,30})/gi,
]

/**
 * Extract CVE identifiers from text (normalized, unique, upper case).
 *
 * @param {string} text
 * @param {number} [max]
 * @returns {string[]}
 */
export function extractCves(text, max = 50) {
  if (typeof text !== 'string') return []
  const cves = []
  const seen = new Set()
  for (const match of refang(text).matchAll(CVE_RE)) {
    const cve = normalizeCve(match[0])
    if (cve && !seen.has(cve)) {
      seen.add(cve)
      cves.push(cve)
      if (cves.length >= max) break
    }
  }
  CVE_RE.lastIndex = 0
  return cves
}

/**
 * Return the threat categories hinted at by text. Never empty: falls back to
 * `['other']` so downstream code can rely on at least one category.
 *
 * @param {string} text
 * @returns {string[]}
 */
export function classifyText(text) {
  if (typeof text !== 'string' || text.length === 0) return ['other']
  const categories = []
  for (const [category, pattern] of CATEGORY_RULES) {
    if (pattern.test(text) && !categories.includes(category)) categories.push(category)
  }
  return categories.length > 0 ? categories : ['other']
}

/**
 * Extract a malware family / threat-actor label from text.
 *
 * @param {string} text
 * @returns {string|undefined}
 */
export function extractFamily(text) {
  if (typeof text !== 'string' || text.length === 0) return undefined
  for (const family of KNOWN_FAMILIES) {
    const pattern = new RegExp(`\\b${family.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')
    if (pattern.test(text)) return family
  }
  for (const pattern of FAMILY_PATTERNS) {
    pattern.lastIndex = 0
    for (const match of text.matchAll(pattern)) {
      const candidate = match[1]
      if (!candidate) continue
      const lower = candidate.toLowerCase()
      if (['the', 'this', 'that', 'these', 'those', 'new', 'unknown', 'multiple'].includes(lower)) continue
      // Require a plausible family label: mixed case or a number.
      if (!/[A-Z0-9]/.test(candidate)) continue
      if (/^\d+$/.test(candidate)) continue
      return candidate
    }
  }
  return undefined
}

/**
 * Build classification metadata from a title + context snippet.
 *
 * @param {string} text
 * @param {{ tags?: string[], sourceTags?: string[], categoryHint?: string }} [options]
 * @returns {{ categories: string[], tags: string[], family?: string, cves: string[] }}
 */
export function classifyContext(text, options = {}) {
  const categories = classifyText(text)
  const cves = extractCves(text)
  const family = extractFamily(text)
  const tags = new Set(options.sourceTags ?? [])
  for (const tag of options.tags ?? []) {
    if (typeof tag === 'string' && tag.trim().length > 0) tags.add(tag.trim().toLowerCase())
  }
  for (const category of categories) {
    if (category !== 'other') tags.add(category)
  }
  if (cves.length > 0) tags.add('cve')
  if (options.categoryHint) tags.add(options.categoryHint.toLowerCase())
  return { categories, tags: [...tags], family, cves }
}

/**
 * Collapse whitespace and truncate a context snippet to the pipeline limit
 * (300 characters). Article bodies must never be stored — only this snippet.
 *
 * @param {string} text
 * @param {number} [max]
 * @returns {string}
 */
export function truncateContext(text, max = 300) {
  if (typeof text !== 'string') return ''
  const collapsed = text
    .replace(/\s+/g, ' ')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '')
    .trim()
  if (collapsed.length <= max) return collapsed
  // Prefer cutting at a word boundary.
  const cut = collapsed.slice(0, max - 1)
  const boundary = cut.lastIndexOf(' ')
  return `${(boundary > max * 0.6 ? cut.slice(0, boundary) : cut).trimEnd()}…`
}

/* -------------------------------------------------------------------------- */
/* Small shared helpers                                                       */
/* -------------------------------------------------------------------------- */

/** Convert a date-ish value to an ISO string, or `undefined`. */
export function toIsoDate(value) {
  if (value === undefined || value === null || value === '') return undefined
  let date
  if (typeof value === 'string') {
    const trimmed = value.trim()
    // Feed timestamps without an explicit zone are UTC in practice (MISP,
    // CISA, abuse.ch, most CERT feeds). Parsing them as local time would
    // shift the recorded first/last-seen values by the crawler's timezone.
    const naive = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2})?(?:\.\d{1,6})?)$/.exec(trimmed)
    if (naive) {
      date = new Date(`${naive[1]}T${naive[2]}Z`)
    } else if (/ UTC$/i.test(trimmed)) {
      date = new Date(`${trimmed.slice(0, -4).trim().replace(' ', 'T')}Z`)
    } else {
      date = new Date(trimmed)
    }
    if (Number.isNaN(date.getTime())) return undefined
  } else if (typeof value === 'number') {
    // MISP/STIX timestamps are sometimes unix seconds.
    date = value > 1e12 ? new Date(value) : new Date(value * 1000)
  } else if (/^\d+$/.test(String(value))) {
    const numeric = Number(value)
    date = numeric > 1e12 ? new Date(numeric) : new Date(numeric * 1000)
  } else {
    date = new Date(String(value))
  }
  if (Number.isNaN(date.getTime())) return undefined
  // Reject implausible dates (before 1990 / far future).
  const year = date.getUTCFullYear()
  if (year < 1990 || year > 2100) return undefined
  return date.toISOString()
}

/**
 * Split a multi-valued field (comma, semicolon, pipe or whitespace separated)
 * into trimmed tokens.
 *
 * @param {unknown} value
 * @returns {string[]}
 */
export function toList(value) {
  if (value === undefined || value === null) return []
  if (Array.isArray(value)) return value.flatMap((item) => toList(item))
  if (typeof value === 'number') return [String(value)]
  if (typeof value !== 'string') return []
  return value
    .split(/[,;|]+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
}
