import { describe, expect, it } from 'vitest'
import { isSafeRedirectTarget } from '../../scripts/lib/http.mjs'

describe('redirect target safety', () => {
  it('allows normal public https/http targets', () => {
    expect(isSafeRedirectTarget('https://example.com/feed.xml')).toBe(true)
    expect(isSafeRedirectTarget('https://93.184.216.34/x')).toBe(true)
    expect(isSafeRedirectTarget('http://example.org/a', 'https://example.com/')).toBe(true)
  })

  it('blocks private, loopback, link-local and metadata IPv4 literals', () => {
    for (const host of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '198.51.100.4']) {
      expect(isSafeRedirectTarget(`http://${host}/`), host).toBe(false)
    }
  })

  it('blocks private/local IPv6 and internal hostnames', () => {
    for (const value of ['http://[::1]/', 'http://[fc00::1]/', 'http://[fe80::1]/', 'http://localhost:8080/', 'http://metadata.google.internal/', 'http://service.local/']) {
      expect(isSafeRedirectTarget(value), value).toBe(false)
    }
  })

  it('rejects non-http(s) and credential-bearing URLs', () => {
    expect(isSafeRedirectTarget('file:///etc/passwd')).toBe(false)
    expect(isSafeRedirectTarget('ftp://example.com/x')).toBe(false)
    expect(isSafeRedirectTarget('https://user:pass@example.com/')).toBe(false)
    expect(isSafeRedirectTarget('not a url')).toBe(false)
  })
})
