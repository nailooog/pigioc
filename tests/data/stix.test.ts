import { afterAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { gunzipSync } from 'node:zlib'
import {
  clampToGeneratedAt,
  stixIndicator,
  stixObservedData,
  writeStixBundle,
} from '../../scripts/lib/export/stix.mjs'
import { makeTempDir, removeTempDir } from './helpers'

const GENERATED_AT = '2026-12-12T00:00:00.000Z'

function indicator(overrides: Record<string, unknown> = {}) {
  return {
    value: '1.2.3.4',
    type: 'ipv4',
    defanged: '1[.]2[.]3[.]4',
    categories: ['c2'],
    tags: ['c2'],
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
    ...overrides,
  }
}

const tempDirs: string[] = []
afterAll(() => {
  for (const dir of tempDirs) removeTempDir(dir)
})

describe('STIX timestamp ordering (QA P2 regression)', () => {
  it('clamps created to the build instant when firstSeen is in the future', () => {
    const future = indicator({
      firstSeen: '2027-01-01T00:00:00.000Z',
      lastSeen: '2027-02-01T00:00:00.000Z',
    })
    const object = stixIndicator(future, GENERATED_AT)
    expect(object.created).toBe(GENERATED_AT)
    expect(object.modified).toBe(GENERATED_AT)
    expect(new Date(object.created).getTime()).toBeLessThanOrEqual(new Date(object.modified).getTime())
    expect(object.valid_from).toBe(object.created)
    // The original (future) sighting stays available for consumers.
    expect(object.x_pig_first_seen).toBe('2027-01-01T00:00:00.000Z')
    expect(object.x_pig_last_seen).toBe('2027-02-01T00:00:00.000Z')
  })

  it('keeps genuine historical timestamps and clamps only observed-data windows', () => {
    const historical = indicator()
    const object = stixIndicator(historical, GENERATED_AT)
    expect(new Date(object.created).getTime()).toBe(new Date('2026-01-01T00:00:00.000Z').getTime())
    expect(new Date(object.modified).getTime()).toBe(new Date(GENERATED_AT).getTime())
    expect(object.x_pig_first_seen).toBe(historical.firstSeen)

    const future = indicator({ firstSeen: '2027-01-01T00:00:00.000Z', lastSeen: '2027-02-01T00:00:00.000Z' })
    const observed = stixObservedData(future, GENERATED_AT)
    expect(observed.first_observed).toBe(GENERATED_AT)
    expect(observed.last_observed).toBe(GENERATED_AT)
    expect(new Date(observed.first_observed).getTime()).toBeLessThanOrEqual(
      new Date(observed.last_observed).getTime(),
    )
    expect(observed.x_pig_first_seen).toBe('2027-01-01T00:00:00.000Z')
  })

  it('clamps via the helper and never returns an invalid date', () => {
    expect(clampToGeneratedAt('2030-01-01T00:00:00.000Z', GENERATED_AT)).toBe(GENERATED_AT)
    expect(clampToGeneratedAt('2020-01-01T00:00:00.000Z', GENERATED_AT)).toBe('2020-01-01T00:00:00.000Z')
    expect(clampToGeneratedAt(undefined, GENERATED_AT)).toBe(GENERATED_AT)
    expect(clampToGeneratedAt('not-a-date', GENERATED_AT)).toBe(GENERATED_AT)
  })

  it('emits a valid bundle whose indicators respect created <= modified', () => {
    const dir = makeTempDir('pigioc-stix-')
    tempDirs.push(dir)
    const file = path.join(dir, 'stix-bundle.json.gz')
    const indicators = [
      indicator({ value: '2027-01-01T00:00:00.000Z', firstSeen: '2027-01-01T00:00:00.000Z' }),
      indicator({ value: 'evil-domain.com', type: 'domain', defanged: 'evil-domain[.]com' }),
      indicator({ value: 'CVE-2026-1234', type: 'cve', defanged: 'CVE-2026-1234', categories: ['exploit'] }),
    ]
    return writeStixBundle(file, indicators, { generatedAt: GENERATED_AT, buildId: 'deadbeefdeadbeef' }).then(() => {
      const bundle = JSON.parse(gunzipSync(fs.readFileSync(file)).toString('utf8'))
      expect(bundle.type).toBe('bundle')
      expect(bundle.spec_version).toBe('2.1')
      const ids = new Set<string>()
      for (const object of bundle.objects as any[]) {
        expect(typeof object.type).toBe('string')
        if (object.id) {
          expect(ids.has(object.id)).toBe(false)
          ids.add(object.id)
        }
        if (object.type === 'indicator') {
          expect(new Date(object.created).getTime()).toBeLessThanOrEqual(new Date(object.modified).getTime())
          expect(object.valid_from).toBe(object.created)
        }
        if (object.type === 'observed-data') {
          expect(new Date(object.first_observed).getTime()).toBeLessThanOrEqual(
            new Date(object.last_observed).getTime(),
          )
        }
      }
      expect((bundle.objects as any[]).filter((object) => object.type === 'indicator')).toHaveLength(3)
    })
  })
})
