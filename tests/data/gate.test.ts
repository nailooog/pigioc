import { describe, expect, it } from 'vitest'
import { checkRedistribution, compareSnapshot, readSnapshot } from '../../scripts/data/gate.mjs'

const previous = {
  indicators: 1000,
  active: 900,
  byType: { ipv4: 500, domain: 400, cve: 100 },
  buildId: 'prev',
  generatedAt: '2026-01-01T00:00:00.000Z',
}

function metaWithSources(sources: Array<Record<string, unknown>>) {
  return {
    counts: { indicators: 950 },
    sources,
    geo: { attribution: 'IP Geolocation by DB-IP (https://db-ip.com)' },
    attribution: ['IP Geolocation by DB-IP (https://db-ip.com)'],
  }
}

describe('readSnapshot', () => {
  it('accepts meta.json and exports manifest shapes', () => {
    expect(readSnapshot({ counts: { indicators: 5 }, buildId: 'x' })).toMatchObject({ indicators: 5, buildId: 'x' })
    expect(readSnapshot({ counts: { indicators: 7 }, generatedAt: 'now' })).toMatchObject({ indicators: 7 })
    expect(readSnapshot({ builds: [] })).toBeNull()
    expect(readSnapshot(null)).toBeNull()
  })
})

describe('compareSnapshot', () => {
  it('passes when the count is stable or grows', () => {
    expect(compareSnapshot({ ...previous, indicators: 950 }, previous).ok).toBe(true)
    expect(compareSnapshot({ ...previous, indicators: 1100 }, previous).ok).toBe(true)
  })

  it('fails on a drop above the threshold', () => {
    const result = compareSnapshot({ ...previous, indicators: 700 }, previous, { maxDrop: 0.2 })
    expect(result.ok).toBe(false)
    expect(result.failures.join(' ')).toContain('dropped')
  })

  it('passes exactly at the threshold boundary', () => {
    expect(compareSnapshot({ ...previous, indicators: 800 }, previous, { maxDrop: 0.2 }).ok).toBe(true)
  })

  it('fails when a previously published type disappears', () => {
    const current = { ...previous, indicators: 1000, byType: { ipv4: 500, domain: 500, cve: 0 } }
    const result = compareSnapshot(current, previous)
    expect(result.ok).toBe(false)
    expect(result.failures.join(' ')).toContain('cve')
  })

  it('warns about very large growth', () => {
    const result = compareSnapshot({ ...previous, indicators: 7000 }, previous, { maxGrowth: 5 })
    expect(result.ok).toBe(true)
    expect(result.warnings.length).toBeGreaterThan(0)
  })

  it('fails without a current count', () => {
    expect(compareSnapshot(null, previous).ok).toBe(false)
    expect(compareSnapshot({ ...previous, indicators: 0 }, previous).ok).toBe(false)
  })

  it('passes when there is no previous snapshot', () => {
    expect(compareSnapshot({ ...previous, indicators: 5 }, null).ok).toBe(true)
  })
})

describe('checkRedistribution', () => {
  it('accepts a clean catalog', () => {
    const result = checkRedistribution(
      metaWithSources([
        {
          id: 'src-a',
          redistribute: true,
          indicators: 10,
          license: 'CC0-1.0',
          attribution: 'A (CC0)',
        },
      ]),
    )
    expect(result.ok).toBe(true)
  })

  it('fails on published indicators from redistribution-disabled sources', () => {
    const result = checkRedistribution(
      metaWithSources([{ id: 'src-private', redistribute: false, indicators: 3, license: 'Copyright' }]),
    )
    expect(result.ok).toBe(false)
    expect(result.failures.join(' ')).toContain('redistribution')
  })

  it('fails when published sources lack licence or geo attribution', () => {
    const result = checkRedistribution(
      metaWithSources([{ id: 'src-a', redistribute: true, indicators: 2 }]),
    )
    expect(result.ok).toBe(false)
    expect(result.failures.join(' ')).toContain('licence')
  })

  it('fails when the DB-IP attribution is missing', () => {
    const meta = metaWithSources([{ id: 'src-a', redistribute: true, indicators: 1, license: 'CC0', attribution: 'A' }])
    meta.geo.attribution = 'nobody'
    meta.attribution = []
    const result = checkRedistribution(meta)
    expect(result.ok).toBe(false)
    expect(result.failures.join(' ')).toContain('DB-IP')
  })
})
