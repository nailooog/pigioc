import { afterAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { gunzipSync } from 'node:zlib'
import {
  MISP_CATEGORY_TYPE_MATRIX,
  MISP_TYPE_MAP,
  isValidMispCategoryType,
  mispAttribute,
  mispCategory,
  writeMispEvent,
} from '../../scripts/lib/export/misp.mjs'
import { makeTempDir, removeTempDir } from './helpers'

const TEMP_DIRS: string[] = []
afterAll(() => {
  for (const dir of TEMP_DIRS) removeTempDir(dir)
})

const SAMPLE_VALUES: Record<string, string> = {
  ipv4: '1.2.3.4',
  ipv6: '2001:db8::1',
  domain: 'evil.pl',
  url: 'https://evil.pl/x',
  md5: 'a'.repeat(32),
  sha1: 'b'.repeat(40),
  sha256: 'c'.repeat(64),
  cve: 'CVE-2026-1234',
  cidr: '8.8.8.0/24',
}

const THREAT_CATEGORIES = [
  'c2',
  'botnet',
  'scanner',
  'bruteforce',
  'tor',
  'proxy',
  'malware-distribution',
  'malware',
  'ransomware',
  'phishing',
  'exploit',
  'apt',
  'spam',
  'suspicious',
  'other',
]

function sampleIndicator(type: string, categories: string[]) {
  return {
    value: SAMPLE_VALUES[type],
    type,
    defanged: SAMPLE_VALUES[type],
    categories,
    tags: categories,
    severity: 'high',
    confidence: 70,
    quality: 70,
    sources: [{ id: 'source-a', name: 'Source A', license: 'CC0-1.0' }],
    observations: 1,
    firstSeen: '2026-01-01T00:00:00.000Z',
    lastSeen: '2026-06-01T00:00:00.000Z',
    status: 'active',
    related: [],
    cves: [],
  }
}

describe('MISP category/type matrix', () => {
  it('matches the documented MISP 2.4 pairs for the types we emit', () => {
    // Valid combinations.
    expect(isValidMispCategoryType('Network activity', 'ip-dst')).toBe(true)
    expect(isValidMispCategoryType('Network activity', 'domain')).toBe(true)
    expect(isValidMispCategoryType('Network activity', 'url')).toBe(true)
    expect(isValidMispCategoryType('Network activity', 'text')).toBe(true)
    expect(isValidMispCategoryType('Payload delivery', 'md5')).toBe(true)
    expect(isValidMispCategoryType('Payload delivery', 'sha1')).toBe(true)
    expect(isValidMispCategoryType('Payload delivery', 'sha256')).toBe(true)
    expect(isValidMispCategoryType('External analysis', 'vulnerability')).toBe(true)
    expect(isValidMispCategoryType('Other', 'text')).toBe(true)
    // Invalid combinations that the old exporter emitted (QA P1 regression).
    expect(isValidMispCategoryType('Network activity', 'sha1')).toBe(false)
    expect(isValidMispCategoryType('Network activity', 'md5')).toBe(false)
    expect(isValidMispCategoryType('Network activity', 'vulnerability')).toBe(false)
    expect(isValidMispCategoryType('Attribution', 'domain')).toBe(false)
    expect(isValidMispCategoryType('Attribution', 'vulnerability')).toBe(false)
    expect(isValidMispCategoryType('Other', 'ip-dst')).toBe(false)
    expect(isValidMispCategoryType('Other', 'domain')).toBe(false)
    expect(isValidMispCategoryType('Other', 'url')).toBe(false)
    expect(isValidMispCategoryType('Payload delivery', 'attacker-controlled-value')).toBe(false)
    // Every default/preferred pair used by the exporter is in the matrix.
    expect(MISP_CATEGORY_TYPE_MATRIX['Network activity']).toBeInstanceOf(Set)
  })

  it('selects a valid category for every type/category combination', () => {
    for (const type of Object.keys(MISP_TYPE_MAP)) {
      for (const category of THREAT_CATEGORIES) {
        const indicator = sampleIndicator(type, [category])
        const attribute = mispAttribute(indicator)
        expect(
          isValidMispCategoryType(attribute.category, attribute.type),
          `${type} with ${category} produced invalid pair ${attribute.category}/${attribute.type}`,
        ).toBe(true)
      }
    }
  })

  it('prefers the semantic category when it is valid, otherwise falls back safely', () => {
    // c2 IP -> Network activity (valid and semantic)
    expect(mispCategory(sampleIndicator('ipv4', ['c2']))).toBe('Network activity')
    // phishing domain/url -> Payload delivery (valid and semantic)
    expect(mispCategory(sampleIndicator('domain', ['phishing']))).toBe('Payload delivery')
    expect(mispCategory(sampleIndicator('url', ['phishing']))).toBe('Payload delivery')
    // hashes with c2 (invalid Network activity pair) -> Payload delivery
    expect(mispCategory(sampleIndicator('sha1', ['c2']))).toBe('Payload delivery')
    expect(mispCategory(sampleIndicator('sha1', ['malware']))).toBe('Payload delivery')
    // apt on a domain: Attribution is invalid, but External analysis is a valid
    // domain pair and keeps the "analysis" semantics.
    expect(mispCategory(sampleIndicator('domain', ['apt']))).toBe('External analysis')
    // unknown/other threat category on a domain (Other invalid) -> Network activity
    expect(mispCategory(sampleIndicator('domain', ['other']))).toBe('Network activity')
    // other/unknown on an IP (Other invalid) -> Network activity
    expect(mispCategory(sampleIndicator('ipv4', ['other']))).toBe('Network activity')
    // CVEs are always External analysis (QA guidance)
    expect(mispCategory(sampleIndicator('cve', ['ransomware']))).toBe('External analysis')
    expect(mispCategory(sampleIndicator('cve', ['exploit']))).toBe('External analysis')
    // CIDR is a text attribute: network activity when valid, other otherwise
    expect(mispCategory(sampleIndicator('cidr', ['scanner']))).toBe('Network activity')
    expect(mispCategory(sampleIndicator('cidr', ['other']))).toBe('Other')
  })
})

describe('MISP event export', () => {
  it('emits only valid category/type pairs and preserves provenance tags', async () => {
    const dir = makeTempDir('pigioc-misp-')
    TEMP_DIRS.push(dir)
    const file = path.join(dir, 'misp-event.json.gz')
    const indicators: any[] = []
    for (const type of Object.keys(MISP_TYPE_MAP)) {
      for (const category of THREAT_CATEGORIES) {
        indicators.push(sampleIndicator(type, [category]))
      }
    }
    await writeMispEvent(file, indicators, { generatedAt: '2026-12-12T00:00:00.000Z', buildId: 'deadbeefdeadbeef' })
    const event = JSON.parse(gunzipSync(fs.readFileSync(file)).toString('utf8'))
    const attributes = event.Event.Attribute as any[]
    expect(attributes).toHaveLength(indicators.length)
    const allowedTypes = new Set(Object.values(MISP_TYPE_MAP))
    for (const attribute of attributes) {
      expect(allowedTypes.has(attribute.type), attribute.type).toBe(true)
      expect(
        isValidMispCategoryType(attribute.category, attribute.type),
        `invalid pair ${attribute.category}/${attribute.type} for ${attribute.value}`,
      ).toBe(true)
      expect(Array.isArray(attribute.Tag)).toBe(true)
      expect(attribute.Tag.some((tag: any) => tag.name.startsWith('pig-ioc:type:'))).toBe(true)
      expect(attribute.Tag.some((tag: any) => tag.name === 'tlp:clear')).toBe(true)
    }
    // The event is still importable JSON with an Event object and uuid.
    expect(event.Event.uuid).toMatch(/^[0-9a-f-]{36}$/)
    expect(event.Event.info).toContain('Pig IOC')
  })
})
