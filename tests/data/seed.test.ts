import { afterAll, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { listFiles, makeTempDir, readJson, REPO_ROOT, removeTempDir, runNode, snapshotTree } from './helpers'

const SEED_DIR = path.join(REPO_ROOT, 'public', 'data', 'v1')

describe('committed seed dataset', () => {
  it('has a representative, attributed dataset', () => {
    const meta = readJson(path.join(SEED_DIR, 'meta.json'))
    expect(meta.schema).toBe(1)
    expect(meta.counts.indicators).toBeGreaterThan(150)
    expect(Object.keys(meta.counts.byType).length).toBeGreaterThanOrEqual(5)
    expect(Object.keys(meta.counts.byCountry).length).toBeGreaterThanOrEqual(5)
    expect(meta.sources.length).toBeGreaterThanOrEqual(5)
    expect(meta.geo.provider).toBe('DB-IP')
    expect(meta.geo.license).toContain('CC BY 4.0')
    expect(meta.geo.attribution).toContain('IP Geolocation by DB-IP')
    expect(meta.attribution.some((line: string) => line.includes('DB-IP'))).toBe(true)
    for (const source of meta.sources) {
      expect(source.redistribute, source.id).toBe(true)
      expect(source.license, source.id).toBeTruthy()
    }
    // The seed intentionally contains expired examples for the UI.
    const statuses = new Set(
      listFiles(path.join(SEED_DIR, 'lookup'))
        .filter((file) => file.endsWith('.json'))
        .flatMap((file) => Object.values(readJson(file).items) as any[])
        .map((indicator: any) => indicator.status),
    )
    expect(statuses.has('active')).toBe(true)
    expect(statuses.has('expired')).toBe(true)
  })

  it('stays under the 3 MiB seed budget', () => {
    const bytes = listFiles(SEED_DIR).reduce((total, file) => total + fs.statSync(file).size, 0)
    expect(bytes).toBeLessThan(3 * 1024 * 1024)
  })

  it('geo country stat matches the byCountry facet (no undefined over-count)', () => {
    const dir = makeTempDir('pigioc-seed-geo-')
    try {
      const result = runNode(['scripts/data/seed.mjs', '--out', dir, '--log-level', 'silent'])
      expect(result.status, result.stdout + result.stderr).toBe(0)
      const meta = readJson(path.join(dir, 'meta.json'))
      const byCountry = Object.keys(meta.counts.byCountry).length
      expect(byCountry).toBeGreaterThan(0)
      expect(meta.stats.geo.countries).toBe(byCountry)
    } finally {
      removeTempDir(dir)
    }
  })

  it('passes strict seed verification', () => {
    const result = runNode(['scripts/data/verify.mjs', '--seed', '--log-level', 'warn'])
    expect(result.status, result.stdout + result.stderr).toBe(0)
  })

  it('rebuilds deterministically without the geo database', () => {
    const first = makeTempDir('pigioc-seed-a-')
    const second = makeTempDir('pigioc-seed-b-')
    try {
      const resultA = runNode(['scripts/data/seed.mjs', '--out', first, '--log-level', 'silent'])
      const resultB = runNode(['scripts/data/seed.mjs', '--out', second, '--log-level', 'silent'])
      expect(resultA.status, resultA.stdout + resultA.stderr).toBe(0)
      expect(resultB.status, resultB.stdout + resultB.stderr).toBe(0)
      const snapshotA = snapshotTree(first)
      const snapshotB = snapshotTree(second)
      expect(Object.keys(snapshotB)).toEqual(Object.keys(snapshotA))
      for (const file of Object.keys(snapshotA)) expect(snapshotB[file], file).toBe(snapshotA[file])
      // The rebuild must match the committed seed byte-for-byte (CI gate).
      const committed = readJson(path.join(SEED_DIR, 'meta.json'))
      const rebuilt = readJson(path.join(first, 'meta.json'))
      expect(rebuilt.buildId).toBe(committed.buildId)
    } finally {
      removeTempDir(first)
      removeTempDir(second)
    }
  })

  afterAll(() => {
    /* temp dirs cleaned per-test */
  })
})
