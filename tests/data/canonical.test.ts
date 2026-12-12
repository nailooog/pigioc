import { describe, expect, it } from 'vitest'
import {
  canonicalizeCidr,
  canonicalizeDomain,
  canonicalizeHash,
  canonicalizeIPv4,
  canonicalizeIPv6,
  canonicalizeUrl,
  defang,
  detectType,
  normalizeValue,
  refang,
} from '../../scripts/lib/canonical.mjs'

describe('refang / defang', () => {
  it('decodes common defanged forms', () => {
    expect(refang('hxxp[:]//bad[.]example[.]com/path')).toBe('http://bad.example.com/path')
    expect(refang('hxxps://bad[.]example[.]com')).toBe('https://bad.example.com')
    expect(refang('<1[.]2[.]3[.]4>,')).toBe('1.2.3.4')
    expect(refang('evil[.]com')).toBe('evil.com')
    expect(refang('evil (.) com')).toBe('evil.com')
    expect(refang('bad\\.example')).toBe('bad.example')
  })

  it('keeps IPv6 literals intact', () => {
    expect(refang('::1')).toBe('::1')
    expect(refang('2001:db8::')).toBe('2001:db8::')
    expect(refang('[::1]')).toBe('::1')
  })

  it('defangs values for display', () => {
    expect(defang('1.2.3.4')).toBe('1[.]2[.]3[.]4')
    expect(defang('https://evil.com/a.b')).toBe('hxxps://evil[.]com/a[.]b')
  })
})

describe('IPv4 canonicalization', () => {
  it('accepts valid addresses and strips decorations', () => {
    expect(canonicalizeIPv4('1.2.3.4')).toBe('1.2.3.4')
    expect(canonicalizeIPv4(' 1[.]2[.]3[.]4 ')).toBe('1.2.3.4')
    expect(canonicalizeIPv4('255.255.255.255')).toBe('255.255.255.255')
  })

  it('rejects malformed and historically ambiguous forms', () => {
    expect(canonicalizeIPv4('01.2.3.4')).toBeNull()
    expect(canonicalizeIPv4('1.2.3')).toBeNull()
    expect(canonicalizeIPv4('1.2.3.256')).toBeNull()
    expect(canonicalizeIPv4('1.2.3.4.5')).toBeNull()
    expect(canonicalizeIPv4('1.2.3.4/24')).toBeNull()
    expect(canonicalizeIPv4('')).toBeNull()
  })
})

describe('IPv6 canonicalization', () => {
  it('serializes per RFC 5952', () => {
    expect(canonicalizeIPv6('2001:0db8:0000:0000:0000:0000:0000:0001')).toBe('2001:db8::1')
    expect(canonicalizeIPv6('2001:DB8::1')).toBe('2001:db8::1')
    expect(canonicalizeIPv6('::1')).toBe('::1')
    expect(canonicalizeIPv6('::')).toBe('::')
    expect(canonicalizeIPv6('[2001:db8::1]')).toBe('2001:db8::1')
    expect(canonicalizeIPv6('::ffff:1.2.3.4')).toBe('::ffff:1.2.3.4')
    expect(canonicalizeIPv6('::FFFF:0102:0304')).toBe('::ffff:1.2.3.4')
  })

  it('rejects invalid literals', () => {
    expect(canonicalizeIPv6('2001:db8::1%eth0')).toBeNull()
    expect(canonicalizeIPv6('2001:db8:::1')).toBeNull()
    expect(canonicalizeIPv6('gggg::1')).toBeNull()
    expect(canonicalizeIPv6('1:2:3:4:5:6:7:8:9')).toBeNull()
  })
})

describe('domain canonicalization', () => {
  it('lowercases, punycodes and strips decorations', () => {
    expect(canonicalizeDomain('EVIL.COM')).toBe('evil.com')
    expect(canonicalizeDomain('evil.com.')).toBe('evil.com')
    expect(canonicalizeDomain('*.Evil[.]COM')).toBe('evil.com')
    expect(canonicalizeDomain('BÜCHER.DE')).toBe('xn--bcher-kva.de')
    expect(canonicalizeDomain('sub.dev.evil.com')).toBe('sub.dev.evil.com')
    expect(canonicalizeDomain('x.onion')).toBe('x.onion')
  })

  it('rejects invalid hosts and extraction noise', () => {
    expect(canonicalizeDomain('localhost')).toBeNull()
    expect(canonicalizeDomain('evil.exe')).toBeNull()
    expect(canonicalizeDomain('foo.local')).toBeNull()
    expect(canonicalizeDomain('foo_bar.com')).toBeNull()
    expect(canonicalizeDomain('1.2.3.4')).toBeNull()
    expect(canonicalizeDomain('https://evil.com')).toBeNull()
    expect(canonicalizeDomain('evil.com:8080')).toBeNull()
    expect(canonicalizeDomain('')).toBeNull()
  })
})

describe('URL canonicalization', () => {
  it('normalizes scheme, host, port, path and fragment', () => {
    expect(canonicalizeUrl('HTTPS://Evil.COM:443/a/../b?x=1#frag')).toBe('https://evil.com/b?x=1')
    expect(canonicalizeUrl('http://evil.com:80/')).toBe('http://evil.com/')
    expect(canonicalizeUrl('https://evil.com:8443/x')).toBe('https://evil.com:8443/x')
    expect(canonicalizeUrl('hxxps://evil[.]com/path')).toBe('https://evil.com/path')
    expect(canonicalizeUrl('https://bücher.de/path')).toBe('https://xn--bcher-kva.de/path')
    expect(canonicalizeUrl('https://[2001:db8::1]:8443/x')).toBe('https://[2001:db8::1]:8443/x')
  })

  it('rejects unsupported schemes, credentials and malformed hosts', () => {
    expect(canonicalizeUrl('ftp://evil.com/x')).toBeNull()
    expect(canonicalizeUrl('http://user:pass@evil.com/')).toBeNull()
    expect(canonicalizeUrl('http://localhost/x')).toBeNull()
    expect(canonicalizeUrl('not a url')).toBeNull()
    expect(canonicalizeUrl('https://')).toBeNull()
  })
})

describe('hashes, CVEs and CIDRs', () => {
  it('normalizes hashes', () => {
    expect(canonicalizeHash('D41D8CD98F00B204E9800998ECF8427E')).toBe('d41d8cd98f00b204e9800998ecf8427e')
    expect(canonicalizeHash(`sha256:${'a'.repeat(64)}`)).toBe('a'.repeat(64))
    expect(canonicalizeHash('abc')).toBeNull()
    expect(canonicalizeHash(`md5:${'a'.repeat(64)}`)).toBeNull()
  })

  it('normalizes CVEs', () => {
    expect(canonicalizeHash).toBeTypeOf('function')
    expect(normalizeValue('cve', 'cve-2024-1234').value).toBe('CVE-2024-1234')
    expect(normalizeValue('cve', 'CVE.2024.12345').value).toBe('CVE-2024-12345')
    expect(normalizeValue('cve', 'CVE-1998-0001').ok).toBe(false)
  })

  it('masks CIDR networks and validates prefixes', () => {
    expect(canonicalizeCidr('1.2.3.4/24')).toBe('1.2.3.0/24')
    expect(canonicalizeCidr('2001:db8::1/32')).toBe('2001:db8::/32')
    expect(canonicalizeCidr('1.2.3.0/33')).toBeNull()
    expect(canonicalizeCidr('2001:db8::/129')).toBeNull()
    expect(canonicalizeCidr('not-a-cidr')).toBeNull()
  })
})

describe('normalizeValue and detectType', () => {
  it('normalizes an explicitly typed value', () => {
    const result = normalizeValue('ipv4', '1[.]2[.]3[.]4')
    expect(result.ok).toBe(true)
    expect(result.value).toBe('1.2.3.4')
    expect(normalizeValue('nope', '1.2.3.4').ok).toBe(false)
    expect(normalizeValue('domain', 'evil.exe').ok).toBe(false)
  })

  it('detects types with confidence', () => {
    const defangedUrl = detectType('hxxps://bad[.]evil-domain[.]com/path')
    expect(defangedUrl.type).toBe('url')
    expect(defangedUrl.value).toBe('https://bad.evil-domain.com/path')
    expect(defangedUrl.confidence).toBeGreaterThan(90)

    expect(detectType('1[.]2[.]3[.]4').type).toBe('ipv4')
    expect(detectType('2001:db8::1').type).toBe('ipv6')
    expect(detectType('evil-domain.com').type).toBe('domain')
    expect(detectType('CVE-2024-1234').type).toBe('cve')
    expect(detectType('a'.repeat(64)).type).toBe('sha256')
    expect(detectType('1.2.3.0/24').type).toBe('cidr')
    expect(detectType('just some words').type).toBeNull()
  })
})
