import { describe, expect, it } from 'vitest'
import { checkAllowlist, classifyDomainNoise, validate } from '../../scripts/lib/validate.mjs'
import { normalizeValue } from '../../scripts/lib/canonical.mjs'

describe('bogon / reserved IP filtering', () => {
  const bogons: Array<[string, string]> = [
    ['0.0.0.0', 'this-network'],
    ['10.1.2.3', 'private'],
    ['100.64.0.1', 'cgnat'],
    ['127.0.0.1', 'loopback'],
    ['169.254.1.1', 'link-local'],
    ['172.16.5.5', 'private'],
    ['192.0.2.10', 'documentation'],
    ['192.168.1.1', 'private'],
    ['198.18.0.1', 'benchmarking'],
    ['198.51.100.1', 'documentation'],
    ['203.0.113.1', 'documentation'],
    ['224.0.0.1', 'multicast'],
    ['240.0.0.1', 'reserved'],
    ['255.255.255.255', 'reserved'],
  ]
  for (const [ip, reason] of bogons) {
    it(`rejects ${ip} (${reason})`, () => {
      const result = validate('ipv4', ip)
      expect(result.valid).toBe(false)
      expect(result.reason).toContain('bogon')
    })
  }

  it('accepts publicly routable addresses', () => {
    expect(validate('ipv4', '1.2.3.4').valid).toBe(true)
    expect(validate('ipv4', '223.5.5.6').valid).toBe(true)
    expect(validate('ipv6', '2400:cb00::1').valid).toBe(true)
  })
})

describe('IPv6 reserved ranges', () => {
  for (const [ip, reason] of [
    ['::', 'unspecified'],
    ['::1', 'loopback'],
    ['fe80::1', 'link-local'],
    ['fd00::1', 'unique-local'],
    ['ff02::1', 'multicast'],
    ['2001:db8::1', 'documentation'],
    ['::ffff:1.2.3.4', 'ipv4-mapped'],
    ['2002::1', '6to4'],
  ] as Array<[string, string]>) {
    it(`rejects ${ip} (${reason})`, () => {
      const result = validate('ipv6', ip)
      expect(result.valid).toBe(false)
      expect(result.reason).toContain('bogon')
    })
  }
})

describe('domain noise filtering', () => {
  it('rejects extraction noise', () => {
    expect(validate('domain', 'evil.exe').valid).toBe(false)
    expect(validate('domain', 'x.local').valid).toBe(false)
    expect(validate('domain', 'sub.localhost').valid).toBe(false)
    expect(validate('domain', 'test.example').valid).toBe(false)
    expect(validate('domain', 'foo.arpa').valid).toBe(false)
    expect(validate('domain', 'localhost').valid).toBe(false)
    expect(validate('domain', 'bad domain.com').valid).toBe(false)
  })

  it('accepts normal domains', () => {
    expect(validate('domain', 'evil-domain.com').valid).toBe(true)
    expect(validate('domain', 'sub.evil.co.uk').valid).toBe(true)
    expect(validate('domain', 'x.onion').valid).toBe(true)
  })

  it('classifies noise reasons', () => {
    expect(classifyDomainNoise('evil.exe')).toContain('file-extension')
    expect(classifyDomainNoise('x.local')).toContain('reserved-tld')
    expect(classifyDomainNoise('evil.com')).toBeNull()
  })
})

describe('URL validation', () => {
  it('rejects bogon hosts and invalid hosts', () => {
    expect(validate('url', 'https://10.0.0.1/x').valid).toBe(false)
    expect(validate('url', 'http://localhost/x').valid).toBe(false)
    expect(validate('url', 'https://evil.com/x').valid).toBe(true)
  })

  it('rejects non-canonical URLs', () => {
    expect(validate('url', 'https://evil.com:443/x').valid).toBe(false)
  })
})

describe('hash / CVE / CIDR validation', () => {
  it('rejects empty-payload hashes', () => {
    expect(validate('md5', 'd41d8cd98f00b204e9800998ecf8427e').valid).toBe(false)
    expect(validate('sha256', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').valid).toBe(false)
    expect(validate('sha256', 'a'.repeat(64)).valid).toBe(true)
    expect(validate('sha1', 'b'.repeat(40)).valid).toBe(true)
  })

  it('validates CIDR networks and broad prefixes', () => {
    expect(validate('cidr', '1.2.3.0/24').valid).toBe(true)
    expect(validate('cidr', '10.0.0.0/8').valid).toBe(false)
    expect(validate('cidr', '1.0.0.0/2').valid).toBe(false)
    expect(validate('cidr', '2001:db8::/32').valid).toBe(false)
  })
})

describe('benign infrastructure allowlist', () => {
  it('detects curated benign entries', () => {
    expect(checkAllowlist('8.8.8.8', 'ipv4').allowlisted).toBe(true)
    expect(checkAllowlist('one.one.one.one', 'domain').allowlisted).toBe(false)
    expect(checkAllowlist('windowsupdate.com', 'domain').allowlisted).toBe(true)
    expect(checkAllowlist('sub.windowsupdate.com', 'domain').allowlisted).toBe(true)
    expect(checkAllowlist('https://github.com/x', 'url').allowlisted).toBe(true)
    expect(checkAllowlist('evil.com', 'domain').allowlisted).toBe(false)
  })

  it('rejects allowlisted values by default but supports flag/off modes', () => {
    expect(validate('ipv4', '8.8.8.8').valid).toBe(false)
    expect(validate('ipv4', '8.8.8.8', { allowlistMode: 'flag' })).toMatchObject({ valid: true, allowlisted: true })
    expect(validate('ipv4', '8.8.8.8', { allowlistMode: 'off' }).valid).toBe(true)
    expect(
      validate('ipv4', '8.8.8.8', { allowlistMode: 'reject', allowlistEvidence: 'strong' }).valid,
    ).toBe(true)
  })
})

describe('validate rejects non-canonical values', () => {
  it('fails when the caller passes a raw (un-normalized) value', () => {
    const normalized = normalizeValue('ipv4', '1[.]2[.]3[.]4')
    expect(validate('ipv4', normalized.value ?? '').valid).toBe(true)
    expect(validate('ipv4', '01.2.3.4').valid).toBe(false)
    expect(validate('unknown-type', 'x').valid).toBe(false)
  })
})
