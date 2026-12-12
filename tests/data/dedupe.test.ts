import { describe, expect, it } from 'vitest'
import { mergeObservations } from '../../scripts/lib/dedupe.mjs'

function observation(overrides: Record<string, unknown>) {
  return {
    type: 'ipv4',
    value: '1.2.3.4',
    sourceId: 'source-a',
    sourceName: 'Source A',
    sourceCategory: 'open-ioc',
    sourceUrl: 'https://a.example/',
    feedUrl: 'https://a.example/feed',
    observedAt: '2026-01-01T00:00:00.000Z',
    firstSeen: '2026-01-01T00:00:00.000Z',
    lastSeen: '2026-01-01T00:00:00.000Z',
    tags: [],
    categories: [],
    structured: true,
    ...overrides,
  }
}

describe('mergeObservations', () => {
  it('merges the same value across sources and feeds', () => {
    const merged = mergeObservations([
      observation({}),
      observation({
        sourceId: 'source-b',
        sourceName: 'Source B',
        sourceCategory: 'cert',
        feedUrl: 'https://b.example/feed',
        observedAt: '2026-02-01T00:00:00.000Z',
        firstSeen: '2025-12-01T00:00:00.000Z',
        lastSeen: '2026-02-01T00:00:00.000Z',
        confidenceHint: 80,
        tags: ['c2'],
        categories: ['c2'],
        family: 'Emotet',
      }),
      // same source but a different feed/article URL is a distinct provenance entry
      observation({
        feedUrl: 'https://a.example/article-2',
        observedAt: '2026-03-01T00:00:00.000Z',
        firstSeen: undefined,
        lastSeen: undefined,
      }),
    ])

    expect(merged).toHaveLength(1)
    const entry = merged[0] as any
    expect(entry.observations).toBe(3)
    expect(entry.sourceCount).toBe(3)
    expect(entry.sources.map((source: any) => `${source.id}|${source.feedUrl}`)).toEqual([
      'source-a|https://a.example/article-2',
      'source-a|https://a.example/feed',
      'source-b|https://b.example/feed',
    ])
    expect(entry.firstSeen).toBe('2025-12-01T00:00:00.000Z')
    expect(entry.lastSeen).toBe('2026-03-01T00:00:00.000Z')
    expect(entry.categories).toEqual(['c2'])
    expect(entry.tags).toEqual(['c2'])
    expect(entry.family).toBe('Emotet')
    expect(entry.confidenceHintMax).toBe(80)
    expect(entry.extraction).toBe('structured')
  })

  it('unions tags/categories/CVEs deterministically', () => {
    const merged = mergeObservations([
      observation({ tags: ['b', 'a'], categories: ['malware'], cves: ['CVE-2024-0002'] }),
      observation({
        sourceId: 'source-b',
        tags: ['c', 'a'],
        categories: ['phishing'],
        cves: ['CVE-2024-0001', 'CVE-2024-0002'],
      }),
    ]) as any[]
    const entry = merged[0] as any
    expect(entry.tags).toEqual(['a', 'b', 'c'])
    expect(entry.categories).toEqual(['malware', 'phishing'])
    expect(entry.cves).toEqual(['CVE-2024-0001', 'CVE-2024-0002'])
  })

  it('extracts related values from the same crawler record and caps them', () => {
    const record = { sourceId: 'source-a', feedUrl: 'https://a.example/feed', observedAt: '2026-01-01T00:00:00.000Z' }
    const observations = Array.from({ length: 30 }, (_, index) =>
      observation({ ...record, type: 'domain', value: `evil${index}.example.com` }),
    )
    const merged = mergeObservations(observations, { maxRelated: 8 }) as any[]
    const first = merged[0] as any
    expect(first.related.length).toBe(8)
    const second = merged[1] as any
    expect(second.related.length).toBe(8)
    expect(first.related).not.toContain(first.value)
  })

  it('skips related links for oversized blocklist-style records (O(n) guard)', () => {
    const record = { sourceId: 'source-a', feedUrl: 'https://a.example/big-blocklist', observedAt: '2026-01-01T00:00:00.000Z' }
    const observations = Array.from({ length: 5000 }, (_, index) =>
      observation({ ...record, type: 'ipv4', value: `11.${(index >> 8) & 255}.${index & 255}.1` }),
    )
    const merged = mergeObservations(observations) as any[]
    expect(merged).toHaveLength(5000)
    for (const entry of merged.slice(0, 10)) expect(entry.related).toEqual([])
  })

  it('does not treat different records as related', () => {
    const merged = mergeObservations([
      observation({ type: 'ipv4', value: '1.1.1.1', feedUrl: 'https://x/a' }),
      observation({ type: 'domain', value: 'evil.com', feedUrl: 'https://x/b' }),
    ]) as any[]
    for (const entry of merged) expect(entry.related).toEqual([])
  })

  it('is deterministic regardless of input order', () => {
    const observations = [
      observation({ type: 'domain', value: 'b.example.com' }),
      observation({ type: 'ipv4', value: '9.9.9.9' }),
      observation({ type: 'ipv4', value: '1.2.3.4' }),
      observation({ type: 'cve', value: 'CVE-2024-1234' }),
    ]
    const forward = mergeObservations(observations)
    const reversed = mergeObservations([...observations].reverse())
    expect(forward.map((entry) => `${entry.type}:${entry.value}`)).toEqual(
      reversed.map((entry) => `${entry.type}:${entry.value}`),
    )
    expect(forward[0]?.type).toBe('ipv4')
  })

  it('marks article extraction when no structured source contributed', () => {
    const merged = mergeObservations([observation({ structured: false })]) as any[]
    expect(merged[0].extraction).toBe('article')
  })
})
