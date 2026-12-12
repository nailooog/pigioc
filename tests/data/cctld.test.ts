import { describe, expect, it } from 'vitest'
import { validate, classifyDomainNoise } from '../../scripts/lib/validate.mjs'
import { canonicalizeDomain, canonicalizeUrl } from '../../scripts/lib/canonical.mjs'
import { extractIndicators, normalizeDomain } from '../../scripts/lib/extract.mjs'

/**
 * Regression tests for ccTLDs that look like file extensions (QA finding P2):
 * `.pl` (Poland), `.py` (Paraguay), `.sh` (Saint Helena), `.md` (Moldova) and
 * `.so` (Somalia) are real IANA TLDs and must be accepted as domains/URLs.
 * Actual file-extension suffixes such as `.exe`, `.dll` and `.jpg` are not
 * TLDs and must keep being filtered as extraction noise.
 */
const REAL_CCTLD_LOOKALIKES = ['pl', 'py', 'sh', 'md', 'so']
const FILE_EXTENSION_SUFFIXES = ['exe', 'dll', 'jpg', 'pdf', 'json']

describe('validation accepts ccTLDs that look like file extensions', () => {
  for (const tld of REAL_CCTLD_LOOKALIKES) {
    it(`accepts evil.${tld} as a domain`, () => {
      expect(canonicalizeDomain(`EVIL.${tld.toUpperCase()}`)).toBe(`evil.${tld}`)
      expect(validate('domain', `evil.${tld}`)).toEqual({ valid: true })
      expect(classifyDomainNoise(`evil.${tld}`)).toBeNull()
    })
  }

  it('accepts URLs on those ccTLDs', () => {
    for (const tld of REAL_CCTLD_LOOKALIKES) {
      const url = `https://evil.${tld}/x`
      expect(validate('url', url), url).toEqual({ valid: true })
      expect(canonicalizeUrl(url)).toBe(url)
    }
  })

  it('still rejects file-extension lookalikes that are not IANA TLDs', () => {
    for (const ext of FILE_EXTENSION_SUFFIXES) {
      const domain = `evil.${ext}`
      expect(validate('domain', domain).valid, domain).toBe(false)
      const result = validate('domain', domain)
      expect(String(result.reason)).toMatch(/^(file-extension|malformed-domain)/)
    }
    expect(classifyDomainNoise('evil.exe')).toContain('file-extension')
    expect(classifyDomainNoise('evil.dll')).toContain('file-extension')
  })
})

describe('extraction accepts ccTLDs that look like file extensions', () => {
  it('normalizes real ccTLD domains', () => {
    for (const tld of REAL_CCTLD_LOOKALIKES) {
      expect(normalizeDomain(`EVIL.${tld}`), tld).toBe(`evil.${tld}`)
    }
    // File names whose suffix is not a TLD are still rejected.
    for (const ext of FILE_EXTENSION_SUFFIXES) {
      expect(normalizeDomain(`evil.${ext}`), ext).toBeNull()
    }
    expect(normalizeDomain('config.json')).toBeNull()
    expect(normalizeDomain('node.js')).toBeNull()
  })

  it('extracts real ccTLD IOCs from text and drops file names', () => {
    const text =
      'C2 domains: evil.pl, evil.py, evil.sh, evil.md and evil.so. ' +
      'Files: evil.exe, evil.dll, evil.jpg, config.json. ' +
      'Payload URL: https://evil.pl/x'
    const found = extractIndicators(text) as Array<{ value: string; type: string }>
    const values = new Set(found.map((item) => item.value))
    for (const tld of REAL_CCTLD_LOOKALIKES) {
      expect(values.has(`evil.${tld}`), `expected domain evil.${tld}: ${JSON.stringify([...values])}`).toBe(true)
    }
    for (const file of ['evil.exe', 'evil.dll', 'evil.jpg', 'config.json']) {
      expect(values.has(file), `${file} must not be extracted`).toBe(false)
    }
    expect(found.some((item) => item.type === 'url' && item.value === 'https://evil.pl/x')).toBe(true)
  })
})
