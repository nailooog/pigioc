import { describe, expect, it } from 'vitest'

interface Extracted {
  value: string
  type: string
  defanged?: string
  raw?: string
}
import {
  BENIGN_DOMAINS,
  classifyContext,
  defangValue,
  detectType,
  extractCves,
  extractFamily,
  extractIndicators,
  isPublicIp,
  isPublicIpv4,
  isPublicIpv4Cidr,
  isPublicIpv6,
  normalizeCve,
  normalizeDomain,
  normalizeIpv4,
  normalizeIpv6,
  normalizeUrl,
  normalizeValue,
  parseCell,
  refang,
  toIsoDate,
  toList,
  truncateContext,
} from '../../scripts/lib/extract.mjs'

describe('defanging', () => {
  it('refangs the common defang styles', () => {
    expect(refang('hxxps://bad[.]test-domain[.]top/a')).toBe('https://bad.test-domain.top/a')
    expect(refang('hXXp://evil(.)test-domain(.)top/')).toBe('http://evil.test-domain.top/')
    expect(refang('bad[dot]test-domain[dot]top')).toBe('bad.test-domain.top')
    expect(refang('1[.]2[.]3[.]4[:]8080')).toBe('1.2.3.4:8080')
    expect(refang('user[@]bad[.]com')).toBe('user@bad.com')
    expect(refang('evil。test-domain。top')).toBe('evil.test-domain.top')
    expect(refang('ｈｔｔｐｓ：／／bad．test-domain．top')).toBe('https://bad.test-domain.top')
    expect(refang('hxxps[://]bad[.]test-domain[.]top')).toBe('https://bad.test-domain.top')
  })

  it('handles non-string input safely', () => {
    expect(refang(undefined as any)).toBe('')
    expect(refang(null as any)).toBe('')
    expect(refang(42 as any)).toBe('')
  })

  it('produces display-safe defanged values', () => {
    expect(defangValue('https://bad.test-domain.top/path')).toBe('hxxps[://]bad[.]test-domain[.]top/path')
    expect(defangValue('http://1.2.3.4:8080/x')).toBe('hxxp[://]1[.]2[.]3[.]4:8080/x')
    expect(defangValue('evil.test-domain.top')).toBe('evil[.]test-domain[.]top')
    expect(defangValue('')).toBe('')
  })
})

describe('normalization', () => {
  it('normalizes public IPv4 literals', () => {
    expect(normalizeIpv4('45.155.205.233')).toBe('45.155.205.233')
    expect(normalizeIpv4('045.155.205.233')).toBeNull()
    expect(normalizeIpv4('999.1.1.1')).toBeNull()
    expect(normalizeIpv4('1.2.3')).toBeNull()
  })

  it('normalizes IPv6 literals and strips brackets', () => {
    expect(normalizeIpv6('[2001:4860:4860::8888]')).toBe('2001:4860:4860::8888')
    expect(normalizeIpv6('45.155.205.233')).toBeNull()
  })

  it('normalizes domains (punycode, lowercase) and rejects junk', () => {
    expect(normalizeDomain('EVIL.test-domain.COM')).toBe('evil.test-domain.com')
    expect(normalizeDomain('中国.cn')).toBe('xn--fiqs8s.cn')
    expect(normalizeDomain('evil.com.attacker.net')).toBe('evil.com.attacker.net')
    expect(normalizeDomain('node.js')).toBeNull()
    // Real IANA ccTLDs that look like file extensions must be accepted.
    expect(normalizeDomain('readme.md')).toBe('readme.md')
    expect(normalizeDomain('evil.pl')).toBe('evil.pl')
    expect(normalizeDomain('evil.py')).toBe('evil.py')
    expect(normalizeDomain('evil.sh')).toBe('evil.sh')
    expect(normalizeDomain('evil.so')).toBe('evil.so')
    expect(normalizeDomain('config.json')).toBeNull()
    expect(normalizeDomain('evil.exe')).toBeNull()
    expect(normalizeDomain('evil.dll')).toBeNull()
    expect(normalizeDomain('evil.jpg')).toBeNull()
    expect(normalizeDomain('localhost')).toBeNull()
    expect(normalizeDomain('a.example.com')).toBeNull()
    expect(normalizeDomain('foo.zzz')).toBeNull()
    expect(normalizeDomain('1.2.3.4')).toBeNull()
    expect(normalizeDomain('google.com')).toBeNull()
    expect(normalizeDomain('google.com', { allowBenign: true })).toBe('google.com')
  })

  it('normalizes URLs and rejects unsafe schemes/private hosts', () => {
    expect(normalizeUrl('hxxps://Bad[.]test-domain[.]top:443/x#frag')).toBe('https://bad.test-domain.top/x')
    expect(normalizeUrl('http://45.155.205.233:80/a')).toBe('http://45.155.205.233/a')
    expect(normalizeUrl('ftp://evil.example.com/x')).toBeNull()
    expect(normalizeUrl('http://127.0.0.1/x')).toBeNull()
    expect(normalizeUrl('http://user:pass@evil.test-domain.top/')).toBeNull()
    expect(normalizeUrl('javascript:alert(1)')).toBeNull()
  })

  it('normalizes CVEs', () => {
    expect(normalizeCve('cve-2024-3400')).toBe('CVE-2024-3400')
    expect(normalizeCve('CVE-2024-12345')).toBe('CVE-2024-12345')
    expect(normalizeCve('CVE-24-1')).toBeNull()
  })

  it('detects value types', () => {
    expect(detectType('45.155.205.233')).toBe('ipv4')
    expect(detectType('2606:4700::6810:84e5')).toBe('ipv6')
    expect(detectType('evil.test-domain.top')).toBe('domain')
    expect(detectType('hxxps://evil[.]test-domain[.]top/a')).toBe('url')
    expect(detectType('CVE-2024-3400')).toBe('cve')
    expect(detectType('d41d8cd98f00b204e9800998ecf8427e')).toBe('md5')
    expect(detectType('da39a3ee5e6b4b0d3255bfef95601890afd80709')).toBe('sha1')
    expect(detectType('a'.repeat(64))).toBe('sha256')
    expect(detectType('45.155.205.0/24')).toBe('cidr')
    expect(detectType('not-an-indicator')).toBeNull()
  })

  it('normalizes values with optional type hints and filters non-public values', () => {
    expect(normalizeValue('45.155.205.233')).toEqual({ value: '45.155.205.233', type: 'ipv4' })
    expect(normalizeValue('10.0.0.1')).toBeNull()
    expect(normalizeValue('evil.test-domain.top')).toEqual({ value: 'evil.test-domain.top', type: 'domain' })
    expect(normalizeValue('evil[.]test-domain[.]top', { type: 'domain' })).toEqual({
      value: 'evil.test-domain.top',
      type: 'domain',
    })
    expect(normalizeValue('fa374b64a6b99e2c4addf32811e54d4e3eacf5e51c9d7661dbc2e0537185fbf6')).toEqual({
      value: 'fa374b64a6b99e2c4addf32811e54d4e3eacf5e51c9d7661dbc2e0537185fbf6',
      type: 'sha256',
    })
    expect(normalizeValue('')).toBeNull()
  })

  it('parseCell rejects multi-value cells but accepts defanged singles', () => {
    expect(parseCell('evil[.]test-domain[.]top')).toEqual({ value: 'evil.test-domain.top', type: 'domain' })
    expect(parseCell('evil.test-domain.top,other.test-domain.top')).toBeNull()
    expect(parseCell('  ')).toBeNull()
  })
})

describe('bogon and reserved address filtering', () => {
  it.each([
    '10.0.0.1',
    '172.16.0.1',
    '192.168.1.1',
    '127.0.0.1',
    '169.254.1.1',
    '100.64.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '240.0.0.1',
    '192.0.2.1',
    '198.51.100.7',
    '203.0.113.9',
    '255.255.255.255',
  ])('rejects reserved IPv4 %s', (ip) => {
    expect(isPublicIpv4(ip)).toBe(false)
    expect(isPublicIp(ip)).toBe(false)
  })

  it.each(['45.155.205.233', '1.1.1.1', '8.8.8.8', '223.5.5.5'])('accepts public IPv4 %s', (ip) => {
    expect(isPublicIpv4(ip)).toBe(true)
  })

  it('handles IPv6 bogon prefixes', () => {
    expect(isPublicIpv6('::1')).toBe(false)
    expect(isPublicIpv6('::')).toBe(false)
    expect(isPublicIpv6('fe80::1')).toBe(false)
    expect(isPublicIpv6('fd00::1')).toBe(false)
    expect(isPublicIpv6('2001:db8::1')).toBe(false)
    expect(isPublicIpv6('2606:4700::6810:84e5')).toBe(true)
    expect(isPublicIpv6('not-an-ip')).toBe(false)
  })

  it('validates CIDR ranges', () => {
    expect(isPublicIpv4Cidr('45.155.205.0/24')).toBe(true)
    expect(isPublicIpv4Cidr('10.0.0.0/8')).toBe(false)
    expect(isPublicIpv4Cidr('45.155.205.0/33')).toBe(false)
    expect(isPublicIpv4Cidr('45.155.205.0')).toBe(false)
  })
})

describe('bulk extraction', () => {
  const sample = [
    'The C2 at hxxps://bad[.]test-domain[.]top/gate and 45.155.205.233:443.',
    'Also 91.240.118.172, evil-domain.top and CVE-2024-3400.',
    'File hashes: fa374b64a6b99e2c4addf32811e54d4e3eacf5e51c9d7661dbc2e0537185fbf6',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'Version node.js 22.1.0 and config.json are not IOCs.',
    'Mail analyst@corp.example.com; network 45.155.205.0/24.',
    'IPv6 2606:4700::6810:84e5 and private 10.0.0.1 and doc 203.0.113.7.',
  ].join('\n')

  it('extracts every IOC type and filters obvious false positives', () => {
    const found = extractIndicators(sample) as Extracted[]
    const byType = (type: string) => found.filter((item: Extracted) => item.type === type).map((item: Extracted) => item.value)
    expect(byType('url')).toContain('https://bad.test-domain.top/gate')
    expect(byType('ipv4')).toContain('45.155.205.233')
    expect(byType('ipv4')).toContain('91.240.118.172')
    expect(byType('domain')).toContain('evil-domain.top')
    expect(byType('cve')).toEqual(expect.arrayContaining(['CVE-2024-3400']))
    expect(byType('sha256')).toHaveLength(2)
    expect(byType('cidr')).toContain('45.155.205.0/24')
    expect(byType('ipv6')).toContain('2606:4700::6810:84e5')
    // False positives / non-public values are filtered.
    expect(byType('ipv4')).not.toContain('10.0.0.1')
    expect(byType('ipv4')).not.toContain('203.0.113.7')
    expect(found.some((item: Extracted) => item.value === 'node.js')).toBe(false)
    expect(found.some((item: Extracted) => item.value === 'config.json')).toBe(false)
    expect(found.some((item: Extracted) => item.value === 'corp.example.com')).toBe(false)
    expect(found.some((item: Extracted) => item.type === 'url' && item.value.includes('answer'))).toBe(false)
  })

  it('deduplicates values and returns defanged display forms', () => {
    const found = extractIndicators('1.2.3.4 is 1[.]2[.]3[.]4 and hxxp://evil[.]top/x') as Extracted[]
    expect(found.filter((item: Extracted) => item.type === 'ipv4')).toHaveLength(1)
    expect(found.find((item: Extracted) => item.type === 'ipv4')?.defanged).toBe('1[.]2[.]3[.]4')
    expect(found.find((item: Extracted) => item.type === 'url')?.value).toBe('http://evil.top/x')
  })

  it('respects type filters, caps and allowBenign', () => {
    expect(extractIndicators(sample, { types: ['cve'] }).every((item: Extracted) => item.type === 'cve')).toBe(true)
    expect(extractIndicators('1.1.1.1 8.8.8.8 9.9.9.9', { max: 2 }).length).toBeLessThanOrEqual(2)
    expect(extractIndicators('see google.com', { allowBenign: true }).some((item: Extracted) => item.value === 'google.com')).toBe(true)
    expect(extractIndicators('see google.com').some((item: Extracted) => item.value === 'google.com')).toBe(false)
  })

  it('returns an empty list for empty input', () => {
    expect(extractIndicators('')).toEqual([])
    expect(extractIndicators(undefined as any)).toEqual([])
  })
})

describe('context classification', () => {
  it('classifies threat categories from text', () => {
    expect(classifyContext('LockBit ransomware gang used C2 servers').categories).toEqual(
      expect.arrayContaining(['ransomware', 'c2']),
    )
    expect(classifyContext('phishing campaign harvesting credentials').categories).toContain('phishing')
    expect(classifyContext('APT29 state-sponsored espionage').categories).toContain('apt')
    expect(classifyContext('SSH brute force attacks').categories).toContain('bruteforce')
    expect(classifyContext('nothing to see here').categories).toEqual(['other'])
  })

  it('extracts malware families and CVEs', () => {
    expect(extractFamily('The family is Emotet and it spreads')).toBe('Emotet')
    expect(extractFamily('tracked as FIN7 infrastructure')).toBe('FIN7')
    expect(extractFamily('nothing here')).toBeUndefined()
    expect(extractCves('CVE-2024-3400 and cve-2023-1234 fixed; duplicate CVE-2024-3400')).toEqual([
      'CVE-2024-3400',
      'CVE-2023-1234',
    ])
  })

  it('builds combined classification with source tags', () => {
    const result = classifyContext('LockBit ransomware CVE-2024-3400', {
      sourceTags: ['open-ioc', 'ransomware'],
      tags: ['C2'],
      categoryHint: 'Malware',
    })
    expect(result.categories).toEqual(expect.arrayContaining(['ransomware']))
    expect(result.tags).toEqual(expect.arrayContaining(['open-ioc', 'c2', 'malware', 'cve']))
    expect(result.cves).toEqual(['CVE-2024-3400'])
    expect(result.family).toBe('LockBit')
  })
})

describe('small utilities', () => {
  it('truncates context to 300 characters at a word boundary', () => {
    const long = 'lorem ipsum dolor '.repeat(100)
    const truncated = truncateContext(long)
    expect(truncated.length).toBeLessThanOrEqual(300)
    expect(truncated.endsWith('…')).toBe(true)
    expect(truncateContext('short text')).toBe('short text')
    expect(truncateContext('a  b\n\nc')).toBe('a b c')
    expect(truncateContext(undefined as any)).toBe('')
  })

  it('converts dates safely', () => {
    expect(toIsoDate('2026-01-01')).toBe('2026-01-01T00:00:00.000Z')
    expect(toIsoDate(1767225600)).toBe('2026-01-01T00:00:00.000Z')
    expect(toIsoDate('not a date')).toBeUndefined()
    expect(toIsoDate('1970-01-01')).toBeUndefined()
    expect(toIsoDate(null)).toBeUndefined()
  })

  it('splits multi-valued lists', () => {
    expect(toList('a, b;c|d')).toEqual(['a', 'b', 'c', 'd'])
    expect(toList(['a', 'b'])).toEqual(['a', 'b'])
    expect(toList(undefined)).toEqual([])
    expect(toList(42)).toEqual(['42'])
  })

  it('exposes the benign-domain policy for documentation', () => {
    expect(BENIGN_DOMAINS.has('cloudflare.com')).toBe(true)
    expect(BENIGN_DOMAINS.size).toBeGreaterThan(50)
  })
})
