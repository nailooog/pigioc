/**
 * Indicator validation: reject unroutable/reserved addresses, malformed or
 * noisy domains, URLs carried on bogons and obviously benign infrastructure
 * that appears in threat feeds by mistake.
 *
 * `validate(type, value, options)` expects an already-canonicalized value and
 * returns `{valid, reason?, allowlisted?, allowlistReason?}`. It never throws.
 *
 * The benign infrastructure allowlist is intentionally tiny: public DNS
 * resolvers, major OS update / CDN domains and a few privacy proxies. It can
 * be disabled or softened with `allowlistMode`:
 *   - `reject` (default): allowlisted value is dropped as noise
 *   - `flag`:   accepted but reported as allowlisted (builder tags it)
 *   - `off`:    no allowlist checks
 * `allowlistEvidence: 'strong'` (builder passes this per observation) keeps a
 * curated entry when the source itself supplied strong malicious evidence.
 */
import { parse as parseTld } from 'tldts'
import {
  canonicalizeCidr,
  canonicalizeDomain,
  canonicalizeIPv4,
  canonicalizeIPv6,
  canonicalizeUrl,
  detectType,
  ipv4ToInt,
  parseCidr,
  parseIPv4,
  parseIPv6,
} from './canonical.mjs'

/**
 * Reserved/bogon IPv4 ranges (IANA special-purpose registry + common
 * operational ranges). Matched inclusively by network and broadcast address.
 * @type {Array<{cidr: string, reason: string}>}
 */
export const IPV4_BOGONS = [
  { cidr: '0.0.0.0/8', reason: 'this-network' },
  { cidr: '10.0.0.0/8', reason: 'private' },
  { cidr: '100.64.0.0/10', reason: 'cgnat' },
  { cidr: '127.0.0.0/8', reason: 'loopback' },
  { cidr: '169.254.0.0/16', reason: 'link-local' },
  { cidr: '172.16.0.0/12', reason: 'private' },
  { cidr: '192.0.0.0/24', reason: 'ietf-protocol' },
  { cidr: '192.0.2.0/24', reason: 'documentation' },
  { cidr: '192.31.196.0/24', reason: 'as112' },
  { cidr: '192.52.193.0/24', reason: 'amt' },
  { cidr: '192.88.99.0/24', reason: '6to4-relay' },
  { cidr: '192.168.0.0/16', reason: 'private' },
  { cidr: '192.175.48.0/24', reason: 'as112' },
  { cidr: '198.18.0.0/15', reason: 'benchmarking' },
  { cidr: '198.51.100.0/24', reason: 'documentation' },
  { cidr: '203.0.113.0/24', reason: 'documentation' },
  { cidr: '224.0.0.0/4', reason: 'multicast' },
  { cidr: '232.0.0.0/8', reason: 'source-specific-multicast' },
  { cidr: '233.252.0.0/24', reason: 'multicast-test' },
  { cidr: '240.0.0.0/4', reason: 'reserved' },
  { cidr: '255.255.255.255/32', reason: 'broadcast' },
]

/**
 * Reserved/bogon IPv6 prefixes.
 * @type {Array<{cidr: string, reason: string}>}
 */
export const IPV6_BOGONS = [
  { cidr: '::/128', reason: 'unspecified' },
  { cidr: '::1/128', reason: 'loopback' },
  { cidr: '::ffff:0:0/96', reason: 'ipv4-mapped' },
  { cidr: '64:ff9b::/96', reason: 'nat64' },
  { cidr: '64:ff9b:1::/48', reason: 'nat64-local' },
  { cidr: '100::/64', reason: 'discard' },
  { cidr: '2001::/32', reason: 'teredo' },
  { cidr: '2001:1::1/128', reason: 'ietf-protocol' },
  { cidr: '2001:1::2/128', reason: 'ietf-protocol' },
  { cidr: '2001:2::/48', reason: 'benchmarking' },
  { cidr: '2001:3::/32', reason: 'amt' },
  { cidr: '2001:4:112::/48', reason: 'as112' },
  { cidr: '2001:10::/28', reason: 'orchid' },
  { cidr: '2001:20::/28', reason: 'orchidv2' },
  { cidr: '2001:30::/28', reason: 'drone-remote-id' },
  { cidr: '2001:db8::/32', reason: 'documentation' },
  { cidr: '2002::/16', reason: '6to4' },
  { cidr: '2620:4f:8000::/48', reason: 'as112' },
  { cidr: '3fff::/20', reason: 'documentation' },
  { cidr: '5f00::/16', reason: 'segment-routing' },
  { cidr: 'fc00::/7', reason: 'unique-local' },
  { cidr: 'fe80::/10', reason: 'link-local' },
  { cidr: 'ff00::/8', reason: 'multicast' },
]

/** TLDs that are reserved/special-use and must never become indicators. */
const RESERVED_TLDS = new Set([
  'local',
  'localdomain',
  'localhost',
  'lan',
  'home',
  'corp',
  'internal',
  'intranet',
  'test',
  'invalid',
  'example',
  'arpa',
])

/** Infrastructure domains that are almost never malicious indicators. */
export const BENIGN_DOMAINS = new Set([
  // Public DNS resolvers / DoH endpoints.
  'google.com',
  'googleapis.com',
  'cloudflare.com',
  'cloudflare-dns.com',
  'quad9.net',
  'opendns.com',
  'open-dns.com',
  // OS / browser update and CDN infrastructure.
  'windowsupdate.com',
  'update.microsoft.com',
  'apple.com',
  'microsoft.com',
  'msftconnecttest.com',
  'mozilla.org',
  'mozilla.net',
  'digicert.com',
  'verisign.com',
  'sectigo.com',
  'globalsign.com',
  'letsencrypt.org',
  'akamai.com',
  'akamaized.net',
  'cloudfront.net',
  'amazonaws.com',
  'googleusercontent.com',
  'gstatic.com',
  'github.com',
  'githubusercontent.com',
  // Standard test/example domains.
  'example.com',
  'example.net',
  'example.org',
])

/** Public resolver / infrastructure IPs that are almost never indicators. */
export const BENIGN_IPS = new Set([
  '8.8.8.8',
  '8.8.4.4',
  '1.1.1.1',
  '1.0.0.1',
  '9.9.9.9',
  '149.112.112.112',
  '208.67.222.222',
  '208.67.220.220',
  '114.114.114.114',
  '114.114.115.115',
  '223.5.5.5',
  '223.6.6.6',
  '119.29.29.29',
  '180.76.76.76',
  '2001:4860:4860::8888',
  '2001:4860:4860::8844',
  '2606:4700:4700::1111',
  '2606:4700:4700::1001',
  '2620:fe::fe',
  '2620:fe::9',
  '2400:3200::1',
  '2400:3200:baba::1',
])

/** Well-known noise hashes (empty payloads / test vectors). */
const NOISE_HASHES = new Set([
  'd41d8cd98f00b204e9800998ecf8427e', // md5("")
  'da39a3ee5e6b4b0d3255bfef95601890afd80709', // sha1("")
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', // sha256("")
])

/**
 * File-extension-like suffixes that are usually extraction noise. Several of
 * these are also real IANA ccTLDs (`.pl`, `.py`, `.sh`, `.md`, `.so`, `.rb`,
 * …); those must be accepted as domains, so membership is checked against
 * tldts before a value is filtered (see `isRealIanaTld`).
 */
const FILE_EXTENSION_TLDS = new Set([
  'exe', 'dll', 'sys', 'drv', 'bat', 'cmd', 'pif', 'scr', 'cpl', 'ocx',
  'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'ps1', 'psm1', 'msi', 'msp', 'mst',
  'jar', 'class', 'apk', 'dex', 'elf', 'bin', 'dat', 'tmp', 'log', 'txt',
  'htm', 'html', 'php', 'asp', 'aspx', 'jsp', 'cgi', 'cfg', 'conf', 'ini',
  'py', 'pl', 'rb', 'sh', 'cpp', 'java', 'lua', 'iso', 'img', 'dmg', 'deb',
  'rpm', 'pkg', 'cab', 'gz', 'tgz', 'bz2', 'xz', 'tar', 'rar', '7z',
  'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'css', 'scss', 'map',
])

/** Minimum sane CIDR prefix per address family (reject whole-internet ranges). */
export const MIN_CIDR_PREFIX = { 4: 8, 6: 16 }

/** Build IPv4 index bounds from a CIDR string. */
function ipv4Range(cidr) {
  const [address, prefixText] = cidr.split('/')
  const prefix = Number(prefixText)
  const network = ipv4ToInt(address)
  const hostBits = 32 - prefix
  const broadcast = (network + 2 ** hostBits - 1) >>> 0
  return { start: network, end: broadcast }
}

const IPV4_BOGON_RANGES = IPV4_BOGONS.map((entry) => ({ ...entry, ...ipv4Range(entry.cidr) }))

function ipv6ToBigInt(address) {
  const groups = parseIPv6(address)
  if (!groups) return null
  let value = 0n
  for (const group of groups) value = (value << 16n) | BigInt(group)
  return value
}

function ipv6Range(cidr) {
  const [address, prefixText] = cidr.split('/')
  const prefix = Number(prefixText)
  const network = ipv6ToBigInt(address)
  if (network === null) return null
  const hostBits = BigInt(128 - prefix)
  const end = network | ((1n << hostBits) - 1n)
  return { start: network, end }
}

const IPV6_BOGON_RANGES = IPV6_BOGONS.map((entry) => ({ ...entry, ...ipv6Range(entry.cidr) }))

/**
 * Find the reason an IPv4/IPv6 literal is reserved, or null when it is a
 * publicly routable address.
 * @param {string} address canonical IP literal
 * @returns {{bogon: true, reason: string}|{bogon: false}}
 */
export function classifyIp(address) {
  const version = parseIPv4(address) ? 4 : parseIPv6(address) ? 6 : 0
  if (version === 4) {
    const value = ipv4ToInt(address)
    for (const range of IPV4_BOGON_RANGES) {
      if (value >= range.start && value <= range.end) return { bogon: true, reason: range.reason }
    }
    return { bogon: false }
  }
  if (version === 6) {
    const value = ipv6ToBigInt(address)
    for (const range of IPV6_BOGON_RANGES) {
      if (range.start === null || range.start === undefined) continue
      if (value >= range.start && value <= range.end) return { bogon: true, reason: range.reason }
    }
    return { bogon: false }
  }
  return { bogon: true, reason: 'unparsable-ip' }
}

/**
 * True when the value is a public DNS resolver / major benign infrastructure
 * endpoint that should not be published as an indicator.
 * @param {string} value canonical value
 * @param {string} type
 * @returns {{allowlisted: boolean, reason?: string}}
 */
export function checkAllowlist(value, type) {
  if (IP_TYPES.has(type)) {
    if (BENIGN_IPS.has(value)) return { allowlisted: true, reason: 'benign-public-infrastructure' }
    return { allowlisted: false }
  }
  let host = null
  if (type === 'domain') host = value
  else if (type === 'url') {
    try {
      host = new URL(value).hostname.replace(/^\[|\]$/g, '')
    } catch {
      host = null
    }
  }
  if (!host) return { allowlisted: false }
  if (BENIGN_IPS.has(host)) return { allowlisted: true, reason: 'benign-public-infrastructure' }
  const lower = host.toLowerCase()
  if (BENIGN_DOMAINS.has(lower)) return { allowlisted: true, reason: 'benign-public-infrastructure' }
  for (const domain of BENIGN_DOMAINS) {
    if (lower.endsWith(`.${domain}`)) return { allowlisted: true, reason: 'benign-public-infrastructure' }
  }
  return { allowlisted: false }
}

const IP_TYPES = new Set(['ipv4', 'ipv6'])

/** Cache of suffix -> IANA-root membership for file-extension-like TLDs. */
const realTldCache = new Map()

/**
 * True when the suffix is a real IANA TLD (e.g. `.pl` = Poland, `.md` =
 * Moldova). File-extension filtering must never reject such ccTLDs.
 * @param {string} tld lowercase suffix
 */
function isRealIanaTld(tld) {
  if (realTldCache.has(tld)) return realTldCache.get(tld)
  let real = false
  try {
    const parsed = parseTld(`probe.${tld}`, { allowPrivateDomains: false })
    real = Boolean(parsed?.isIcann)
  } catch {
    real = false
  }
  realTldCache.set(tld, real)
  return real
}

/**
 * Domain-specific noise checks (files/versions/local names/etc).
 * @param {string} domain canonical domain
 * @returns {string|null} drop reason
 */
export function classifyDomainNoise(domain) {
  const labels = domain.split('.')
  const tld = labels[labels.length - 1]
  if (labels.length < 2) return 'single-label'
  if (RESERVED_TLDS.has(tld)) return `reserved-tld:${tld}`
  if (FILE_EXTENSION_TLDS.has(tld) && !isRealIanaTld(tld)) return `file-extension:${tld}`
  // Version-like domains: v1.2.3, 1.2.3.4 (IP already handled), app-1.2.exe.
  if (/^v?\d+$/.test(labels[0]) && labels.length === 2 && /^\d+$/.test(tld)) return 'version-like'
  if (labels.some((label) => /^\d+\.\d+$/.test(label))) return 'version-like'
  // Long random DGA-ish labels are valid indicators, not noise: keep them.
  if (domain === 'localhost' || domain.endsWith('.localhost')) return 'localhost'
  return null
}

/**
 * Validate a canonical indicator.
 *
 * @param {string} type
 * @param {string} value canonical value
 * @param {{allowlistMode?: 'reject'|'flag'|'off', allowlistEvidence?: 'weak'|'strong',
 *   minCidrPrefix?: {4?: number, 6?: number}} [options]
 * @returns {{valid: boolean, reason?: string, allowlisted?: boolean, allowlistReason?: string, bogon?: string}}
 */
export function validate(type, value, options = {}) {
  if (typeof value !== 'string' || value === '') return { valid: false, reason: 'empty-value' }
  const allowlistMode = options.allowlistMode ?? 'reject'
  const allowlistEvidence = options.allowlistEvidence ?? 'weak'

  const maybeAllowlist = () => {
    if (allowlistMode === 'off') return { valid: true }
    const check = checkAllowlist(value, type)
    if (!check.allowlisted) return { valid: true }
    if (allowlistMode === 'flag') return { valid: true, allowlisted: true, allowlistReason: check.reason }
    if (allowlistEvidence === 'strong') return { valid: true, allowlisted: true, allowlistReason: check.reason }
    return { valid: false, reason: check.reason ?? 'benign-public-infrastructure', allowlisted: true }
  }

  switch (type) {
    case 'ipv4': {
      if (!parseIPv4(value)) return { valid: false, reason: 'malformed-ipv4' }
      const bogons = classifyIp(value)
      if (bogons.bogon) return { valid: false, reason: `bogon:${bogons.reason}`, bogon: bogons.reason }
      return maybeAllowlist()
    }
    case 'ipv6': {
      if (!parseIPv6(value)) return { valid: false, reason: 'malformed-ipv6' }
      const bogons = classifyIp(value)
      if (bogons.bogon) return { valid: false, reason: `bogon:${bogons.reason}`, bogon: bogons.reason }
      return maybeAllowlist()
    }
    case 'cidr': {
      const parsed = parseCidr(value)
      if (!parsed) return { valid: false, reason: 'malformed-cidr' }
      const network = canonicalizeCidr(value)
      if (!network) return { valid: false, reason: 'malformed-cidr' }
      const minPrefix = MIN_CIDR_PREFIX[parsed.version]
      const configuredMin = options.minCidrPrefix?.[parsed.version] ?? minPrefix
      if (parsed.prefix < configuredMin) return { valid: false, reason: `too-broad-cidr:${parsed.prefix}` }
      // Reject ranges fully contained in a reserved/bogon block.
      const bits = parsed.version === 4 ? 32 : 128
      const networkBig = parsed.version === 4 ? BigInt(parsed.network) : parsed.network
      const broadcastBig = networkBig | ((1n << BigInt(bits - parsed.prefix)) - 1n)
      const ranges = parsed.version === 4 ? IPV4_BOGON_RANGES : IPV6_BOGON_RANGES
      for (const range of ranges) {
        const start = typeof range.start === 'bigint' ? range.start : BigInt(range.start)
        const end = typeof range.end === 'bigint' ? range.end : BigInt(range.end)
        if (networkBig >= start && broadcastBig <= end) {
          return { valid: false, reason: `bogon-cidr:${range.reason}` }
        }
      }
      return { valid: true }
    }
    case 'domain': {
      // Report recognizable noise reasons before generic "malformed" so the
      // builder statistics stay actionable (evil.exe -> file-extension:exe).
      const light = String(value).toLowerCase().replace(/\.$/, '')
      if (/^[a-z0-9.-]+$/.test(light) && light.includes('.')) {
        const earlyNoise = classifyDomainNoise(light)
        if (earlyNoise) return { valid: false, reason: earlyNoise }
      }
      const canonical = canonicalizeDomain(value)
      if (!canonical || canonical !== value) return { valid: false, reason: 'malformed-domain' }
      const noise = classifyDomainNoise(value)
      if (noise) return { valid: false, reason: noise }
      return maybeAllowlist()
    }
    case 'url': {
      const canonical = canonicalizeUrl(value)
      if (!canonical || canonical !== value) return { valid: false, reason: 'malformed-url' }
      const host = new URL(value).hostname.replace(/^\[|\]$/g, '')
      const version = parseIPv4(host) ? 4 : parseIPv6(host) ? 6 : 0
      if (version) {
        const bogons = classifyIp(host)
        if (bogons.bogon) return { valid: false, reason: `bogon-host:${bogons.reason}` }
      } else {
        const domain = canonicalizeDomain(host)
        if (!domain) return { valid: false, reason: 'invalid-url-host' }
        const noise = classifyDomainNoise(domain)
        if (noise) return { valid: false, reason: `url-${noise}` }
      }
      return maybeAllowlist()
    }
    case 'md5':
    case 'sha1':
    case 'sha256': {
      if (value.length !== { md5: 32, sha1: 40, sha256: 64 }[type]) return { valid: false, reason: `malformed-${type}` }
      if (!/^[a-f0-9]+$/.test(value)) return { valid: false, reason: `malformed-${type}` }
      if (NOISE_HASHES.has(value)) return { valid: false, reason: 'empty-payload-hash' }
      return { valid: true }
    }
    case 'cve': {
      if (!/^CVE-\d{4}-\d{4,7}$/.test(value)) return { valid: false, reason: 'malformed-cve' }
      return { valid: true }
    }
    default:
      return { valid: false, reason: `unknown-type:${type}` }
  }
}

/**
 * Validate a raw value by first detecting its type. Used by verify tooling.
 * @param {string} raw
 * @param {object} [options]
 */
export function validateRaw(raw, options = {}) {
  const detected = detectType(raw)
  if (!detected.type) return { valid: false, reason: detected.reason ?? 'unrecognized', detected }
  return { ...validate(detected.type, detected.value, options), detected }
}

/** All validation reason prefixes, for documentation/stats tooling. */
export const VALIDATION_REASON_GROUPS = {
  malformed: /^malformed-|^empty-value|^unknown-type/,
  bogon: /^bogon|^too-broad-cidr/,
  noise: /^file-extension|^version-like|^reserved-tld|^single-label|^localhost|^empty-payload-hash/,
  allowlist: /benign-public-infrastructure/,
}
