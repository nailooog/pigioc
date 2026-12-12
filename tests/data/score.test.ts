import { describe, expect, it } from 'vitest'
import {
  TTL_DAYS,
  computeConfidence,
  computeQuality,
  computeStatus,
  scoreIndicator,
} from '../../scripts/lib/score.mjs'
import { fnv1a32, adaptiveBucketCount, bucketOf, groupIntoBuckets } from '../../scripts/lib/bucket.mjs'

const NOW = new Date('2026-06-01T00:00:00.000Z')
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString()

function source(overrides: Record<string, unknown> = {}) {
  return { id: 'unknown', category: 'open-ioc', confidence: 70, ...overrides }
}

function evidence(overrides: Record<string, unknown> = {}) {
  return {
    type: 'ipv4',
    value: '1.2.3.4',
    sources: [source()],
    firstSeen: daysAgo(10),
    lastSeen: daysAgo(1),
    categories: ['c2'],
    tags: [],
    extraction: 'structured',
    ...overrides,
  }
}

describe('confidence scoring', () => {
  it('grows with corroborating sources', () => {
    const one = computeConfidence(evidence({ sources: [source()] }), { now: NOW })
    const two = computeConfidence(
      evidence({ sources: [source(), source({ id: 'other' })] }),
      { now: NOW },
    )
    const three = computeConfidence(
      evidence({ sources: [source(), source({ id: 'other' }), source({ id: 'third' })] }),
      { now: NOW },
    )
    expect(two).toBeGreaterThan(one)
    expect(three).toBeGreaterThan(two)
  })

  it('prefers reliable sources and structured feeds', () => {
    const community = computeConfidence(evidence({ sources: [source({ category: 'community' })] }), { now: NOW })
    const government = computeConfidence(evidence({ sources: [source({ category: 'government' })] }), { now: NOW })
    const article = computeConfidence(evidence({ extraction: 'article' }), { now: NOW })
    const structured = computeConfidence(evidence({ extraction: 'structured' }), { now: NOW })
    expect(government).toBeGreaterThan(community)
    expect(structured).toBeGreaterThan(article)
  })

  it('decays with stale sightings', () => {
    const fresh = computeConfidence(evidence({ lastSeen: daysAgo(1) }), { now: NOW })
    const stale = computeConfidence(evidence({ lastSeen: daysAgo(500) }), { now: NOW })
    expect(stale).toBeLessThan(fresh)
  })

  it('stays within 0-100', () => {
    for (const value of [
      computeConfidence(evidence({ lastSeen: null }), { now: NOW }),
      computeConfidence(evidence({ sources: [] }), { now: NOW }),
    ]) {
      expect(value).toBeGreaterThanOrEqual(0)
      expect(value).toBeLessThanOrEqual(100)
    }
  })
})

describe('quality scoring', () => {
  it('rewards validation strength, specificity, severity and geo', () => {
    const base = computeQuality(
      { ...evidence(), confidence: 60, severity: 'medium', geo: undefined },
      { now: NOW },
    )
    const hash = computeQuality(
      { ...evidence({ type: 'sha256' }), confidence: 60, severity: 'medium', geo: undefined },
      { now: NOW },
    )
    const geo = computeQuality(
      { ...evidence(), confidence: 60, severity: 'medium', geo: { countryCode: 'US' } },
      { now: NOW },
    )
    const severe = computeQuality(
      { ...evidence(), confidence: 60, severity: 'critical', geo: undefined },
      { now: NOW },
    )
    expect(hash).toBeGreaterThan(base)
    expect(geo).toBeGreaterThan(base)
    expect(severe).toBeGreaterThan(base)
  })

  it('rewards multi-source corroboration', () => {
    const single = computeQuality(
      { ...evidence(), confidence: 60, severity: 'high' },
      { now: NOW },
    )
    const multi = computeQuality(
      {
        ...evidence({ sources: [source(), source({ id: 'b' }), source({ id: 'c' })] }),
        confidence: 60,
        severity: 'high',
      },
      { now: NOW },
    )
    expect(multi).toBeGreaterThan(single)
  })
})

describe('status / TTL', () => {
  it('uses the documented per-type TTLs', () => {
    expect(TTL_DAYS.ipv4).toBe(30)
    expect(TTL_DAYS.domain).toBe(90)
    expect(TTL_DAYS.sha256).toBe(365)
  })

  it('expires IPs after 30 days and domains after 90 days', () => {
    expect(computeStatus({ type: 'ipv4', lastSeen: daysAgo(29) }, { now: NOW })).toBe('active')
    expect(computeStatus({ type: 'ipv4', lastSeen: daysAgo(31) }, { now: NOW })).toBe('expired')
    expect(computeStatus({ type: 'domain', lastSeen: daysAgo(89) }, { now: NOW })).toBe('active')
    expect(computeStatus({ type: 'domain', lastSeen: daysAgo(91) }, { now: NOW })).toBe('expired')
    expect(computeStatus({ type: 'sha256', lastSeen: daysAgo(300) }, { now: NOW })).toBe('active')
    expect(computeStatus({ type: 'sha256', lastSeen: daysAgo(400) }, { now: NOW })).toBe('expired')
  })

  it('falls back to firstSeen when lastSeen is unknown', () => {
    expect(computeStatus({ type: 'url', firstSeen: daysAgo(10) }, { now: NOW })).toBe('active')
    expect(computeStatus({ type: 'url', firstSeen: daysAgo(40) }, { now: NOW })).toBe('expired')
    expect(computeStatus({ type: 'url' }, { now: NOW })).toBe('expired')
  })

  it('marks explicit false positives as whitelisted', () => {
    expect(computeStatus({ type: 'domain', lastSeen: daysAgo(1), tags: ['false-positive'] }, { now: NOW })).toBe(
      'whitelisted',
    )
  })

  it('scoreIndicator returns all three fields', () => {
    const result = scoreIndicator(evidence(), { now: NOW })
    expect(result).toEqual({ confidence: expect.any(Number), quality: expect.any(Number), status: 'active' })
  })
})

describe('bucket hashing', () => {
  it('matches known FNV-1a vectors', () => {
    expect(fnv1a32('')).toBe(2166136261)
    expect(fnv1a32('a')).toBe(3826002220)
    expect(fnv1a32('foobar')).toBe(3214735720)
  })

  it('is deterministic and utf8-based', () => {
    expect(fnv1a32('evil.com')).toBe(fnv1a32('evil.com'))
    expect(fnv1a32('bücher.de')).not.toBe(fnv1a32('bucher.de'))
  })

  it('chooses adaptive power-of-two bucket counts', () => {
    expect(adaptiveBucketCount('ipv4', 0)).toBe(1)
    expect(adaptiveBucketCount('ipv4', 100)).toBe(1)
    expect(adaptiveBucketCount('ipv4', 300)).toBe(2)
    expect(adaptiveBucketCount('ipv4', 1000)).toBe(4)
    expect(adaptiveBucketCount('ipv4', 60_000)).toBe(256)
    expect(adaptiveBucketCount('url', 60_000)).toBe(128)
    expect(adaptiveBucketCount('ipv6', 1_000_000)).toBe(32)
    for (const type of ['ipv4', 'domain', 'url', 'md5', 'ipv6', 'cve', 'cidr']) {
      for (const count of [0, 1, 149, 150, 151, 1000, 1_000_000]) {
        const buckets = adaptiveBucketCount(type, count)
        expect(buckets).toBeGreaterThanOrEqual(1)
        expect((buckets & (buckets - 1)) === 0).toBe(true)
      }
    }
  })

  it('maps values into valid buckets and groups them', () => {
    for (const type of ['ipv4', 'domain', 'url', 'sha256', 'cve']) {
      const buckets = adaptiveBucketCount(type, 1000)
      for (const value of ['1.2.3.4', 'evil.com', 'https://evil.com/x', 'a'.repeat(64), 'CVE-2024-1234']) {
        const index = bucketOf(type, value, buckets)
        expect(index).toBeGreaterThanOrEqual(0)
        expect(index).toBeLessThan(buckets)
      }
    }
    const items = [{ value: 'a' }, { value: 'b' }, { value: 'c' }]
    const grouped = groupIntoBuckets('domain', items, 2, (item) => item.value)
    expect([...grouped.values()].flat().length).toBe(3)
  })
})
