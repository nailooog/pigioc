import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  GEO_ATTRIBUTION,
  asnRecordToAsn,
  cityRecordToGeo,
  lookupIp,
  openGeoReaders,
} from '../../scripts/lib/geo-db.mjs'
import { createGeoEnricher } from '../../scripts/lib/geo.mjs'
import type { GeoIndicator } from '../../scripts/lib/geo.mjs'
import { makeTempDir, removeTempDir } from '../data/helpers'

function mockReaders() {
  const city: Record<string, object> = {
    '8.8.8.8': {
      country: { iso_code: 'US', names: { en: 'United States' } },
      subdivisions: [{ names: { en: 'California' } }],
      city: { names: { en: 'Mountain View' } },
      location: { latitude: 37.4, longitude: -122.1, accuracy_radius: 20, time_zone: 'America/Los_Angeles' },
    },
    '1.1.1.1': {
      country: { iso_code: 'AU', names: { en: 'Australia' } },
      city: { names: { en: 'Sydney' } },
      location: { latitude: -33.86, longitude: 151.2, accuracy_radius: 50, time_zone: 'Australia/Sydney' },
    },
  }
  const asn: Record<string, object> = {
    '8.8.8.8': { autonomous_system_number: 15169, autonomous_system_organization: 'Google LLC', autonomous_system_country_code: 'US' },
    '1.1.1.1': { autonomous_system_number: 13335, autonomous_system_organization: 'Cloudflare, Inc.', autonomous_system_country_code: 'US' },
  }
  return {
    city: { get: (ip: string) => city[ip] ?? null, metadata: { databaseType: 'mock-city' } },
    asn: { get: (ip: string) => asn[ip] ?? null, metadata: { databaseType: 'mock-asn' } },
  }
}

describe('geo record mapping', () => {
  it('maps maxmind city records to GeoInfo', () => {
    const geo = cityRecordToGeo(mockReaders().city.get('8.8.8.8'))
    expect(geo).toEqual({
      country: 'United States',
      countryCode: 'US',
      region: 'California',
      city: 'Mountain View',
      lat: 37.4,
      lon: -122.1,
      accuracyKm: 20,
      timezone: 'America/Los_Angeles',
    })
    expect(cityRecordToGeo(null)).toBeNull()
  })

  it('maps maxmind ASN records to AsnInfo', () => {
    expect(asnRecordToAsn(mockReaders().asn.get('8.8.8.8'))).toEqual({
      asn: 15169,
      org: 'Google LLC',
      countryCode: 'US',
    })
    expect(asnRecordToAsn({})).toBeNull()
  })

  it('looks up both databases and tolerates misses', () => {
    const readers = mockReaders()
    expect(lookupIp('1.1.1.1', readers).geo?.countryCode).toBe('AU')
    expect(lookupIp('1.1.1.1', readers).asn?.asn).toBe(13335)
    expect(lookupIp('192.0.2.10', readers)).toEqual({ geo: null, asn: null })
    expect(lookupIp('not-an-ip', readers)).toEqual({ geo: null, asn: null })
  })
})

describe('geo enricher', () => {
  it('enriches IPs with geo + ASN and caches lookups', async () => {
    const enricher = createGeoEnricher({ readers: mockReaders() })
    const init = await enricher.init()
    expect(init.available).toBe(true)
    const ip: GeoIndicator = { type: 'ipv4', value: '8.8.8.8' }
    await enricher.enrichIndicator(ip)
    expect(ip.geo).toMatchObject({ countryCode: 'US', city: 'Mountain View' })
    expect(ip.asn).toMatchObject({ asn: 15169, org: 'Google LLC' })
    await enricher.enrichIndicator({ type: 'ipv4', value: '8.8.8.8' })
    const stats = enricher.stats()
    expect(stats.ipsGeolocated).toBe(2)
    expect(enricher.geoInfo().attribution).toBe(GEO_ATTRIBUTION)
    expect(enricher.geoInfo().license).toBe('CC BY 4.0')
    enricher.close()
  })

  it('uses frozen precomputed enrichment (committed seed path)', async () => {
    const enricher = createGeoEnricher({
      precomputedGeo: {
        '1.1.1.1': { geo: { country: 'Australia', countryCode: 'AU' }, asn: { asn: 13335 } },
      },
    })
    const init = await enricher.init()
    expect(init.available).toBe(true)
    const indicator: GeoIndicator = { type: 'ipv4', value: '1.1.1.1' }
    await enricher.enrichIndicator(indicator)
    expect(indicator.geo).toMatchObject({ countryCode: 'AU' })
    expect(indicator.asn).toMatchObject({ asn: 13335 })
    expect(enricher.geoInfo().cityDb).toBe(true)
  })

  it('resolves domains when enabled (bounded, mock resolver)', async () => {
    const calls: string[] = []
    const enricher = createGeoEnricher({
      readers: mockReaders(),
      resolveDomains: true,
      domainLimit: 5,
      resolver: {
        resolve4: async (host: string) => {
          calls.push(host)
          return host === 'evil-example.com' ? ['8.8.8.8'] : []
        },
        resolve6: async () => [],
      },
    })
    await enricher.init()
    const domain: GeoIndicator = { type: 'domain', value: 'evil-example.com' }
    await enricher.enrichIndicator(domain)
    expect(calls).toEqual(['evil-example.com'])
    expect(domain.geo).toMatchObject({ countryCode: 'US' })
    // Cache: second call must not re-resolve.
    await enricher.enrichIndicator({ type: 'domain', value: 'evil-example.com' })
    expect(calls).toHaveLength(1)
  })

  it('does not resolve domains by default', async () => {
    const enricher = createGeoEnricher({ readers: mockReaders() })
    await enricher.init()
    const domain: GeoIndicator = { type: 'domain', value: 'evil-example.com' }
    await enricher.enrichIndicator(domain)
    expect(domain).not.toHaveProperty('geo')
  })
})

describe('geo database availability', () => {
  let emptyDir: string
  beforeAll(() => {
    emptyDir = makeTempDir('pigioc-geo-empty-')
  })
  afterAll(() => removeTempDir(emptyDir))

  it('degrades gracefully when databases are missing', async () => {
    const enricher = createGeoEnricher({ geoDir: emptyDir })
    const init = await enricher.init()
    expect(init.available).toBe(false)
    expect(init.warnings.length).toBeGreaterThan(0)
    const ip: GeoIndicator = { type: 'ipv4', value: '1.2.3.4' }
    await enricher.enrichIndicator(ip)
    expect(ip).not.toHaveProperty('geo')
    expect(enricher.geoInfo().cityDb).toBe(false)
  })

  it('fails hard when geo is required', async () => {
    const enricher = createGeoEnricher({ geoDir: emptyDir, requireGeo: true })
    await expect(enricher.init()).rejects.toMatchObject({ code: 'GEO_UNAVAILABLE' })
  })

  it('openGeoReaders throws only with requireGeo', () => {
    expect(() => openGeoReaders(emptyDir)).not.toThrow()
    const opened = openGeoReaders(emptyDir)
    expect(opened.available).toBe(false)
    expect(opened.warnings.length).toBeGreaterThan(0)
    expect(() => openGeoReaders(emptyDir, { requireGeo: true })).toThrow(/Geo database required/)
  })
})
