import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { gunzipSync } from 'node:zlib'
import {
  listFiles,
  makeTempDir,
  must,
  readFixture,
  readJson,
  removeTempDir,
  runNode,
  snapshotTree,
  writeCrawlInput,
} from './helpers'

const NOW = '2026-01-10T00:00:00.000Z'
const BUILD = ['scripts/data/build.mjs']
const VERIFY = ['scripts/data/verify.mjs']

function buildArgs(inputDir: string, outDir: string, exportsDir: string, extra: string[] = []): string[] {
  return [...BUILD, '--in', inputDir, '--out', outDir, '--exports', exportsDir, '--geo', path.join(path.dirname(outDir), 'missing-geo'), '--now', NOW, '--log-level', 'warn', ...extra]
}

function sha256(file: string): string {
  return createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

function dirBytes(dir: string): number {
  return listFiles(dir).reduce((total, file) => total + fs.statSync(file).size, 0)
}

describe('data builder (fixture crawl output)', () => {
  let root: string
  let inputDir: string
  let outDir: string
  let exportsDir: string
  let buildResult: ReturnType<typeof runNode>

  beforeAll(() => {
    root = makeTempDir('pigioc-build-')
    inputDir = writeCrawlInput(
      path.join(root, 'in'),
      readFixture<unknown[]>('sample-observations.json'),
      readFixture<unknown[]>('sample-sources.json'),
      {
        schema: 1,
        startedAt: NOW,
        finishedAt: NOW,
        durationMs: 10,
        sources: [],
        totals: { records: 14, sourcesOk: 3, sourcesFailed: 0, sourcesDegraded: 1 },
        degraded: true,
      },
    )
    outDir = path.join(root, 'out')
    exportsDir = path.join(root, 'exports')
    buildResult = runNode(buildArgs(inputDir, outDir, exportsDir))
  })

  afterAll(() => removeTempDir(root))

  it('builds successfully', () => {
    expect(buildResult.status, buildResult.stdout + buildResult.stderr).toBe(0)
  })

  it('writes the documented artifact set', () => {
    for (const relative of ['meta.json', 'sources.json', 'schema.json', 'openapi.yaml', 'checksums.json', 'README.md']) {
      expect(fs.existsSync(path.join(outDir, relative)), relative).toBe(true)
    }
    expect(fs.existsSync(path.join(outDir, 'lookup', 'ipv4', '0.json'))).toBe(true)
    expect(fs.existsSync(path.join(outDir, 'feeds', 'ipv4', 'index.json'))).toBe(true)
    expect(fs.existsSync(path.join(outDir, 'feeds', 'ipv4', '0.json'))).toBe(true)
    expect(fs.existsSync(path.join(outDir, 'geo', 'countries.json'))).toBe(true)
  })

  it('publishes active, valid, redistribution-enabled indicators only', () => {
    const meta = readJson(path.join(outDir, 'meta.json'))
    expect(meta.schema).toBe(1)
    expect(meta.counts.indicators).toBe(5)
    expect(meta.counts.byType).toEqual({ ipv4: 1, domain: 1, url: 1, sha256: 1, cve: 1 })
    expect(meta.stats.observations).toBe(8)
    expect(meta.stats.dropped).toBe(6)
    expect(meta.stats.redistribution.observations).toBe(1)
    expect(meta.stats.redistribution.sources).toEqual(['source-private'])
    expect(Object.keys(meta.stats.dropReasons).length).toBeGreaterThanOrEqual(4)
    // Expired CVE is not published by default.
    const shardValues = Object.values(readJson(path.join(outDir, 'lookup', 'cve', '0.json')).items) as any[]
    expect(shardValues.map((indicator) => indicator.value)).toEqual(['CVE-2024-1234'])
  })

  it('merges cross-source evidence and classifies/defangs', () => {
    const shard = readJson(path.join(outDir, 'lookup', 'ipv4', '0.json'))
    const indicator = shard.items['1.2.3.4']
    expect(indicator).toBeDefined()
    expect(indicator.sources).toHaveLength(2)
    expect(indicator.sources.map((source: any) => source.id).sort()).toEqual(['source-alpha', 'source-beta'])
    expect(indicator.defanged).toBe('1[.]2[.]3[.]4')
    expect(indicator.categories).toContain('c2')
    expect(indicator.family).toBe('Emotet')
    expect(indicator.confidence).toBeGreaterThan(0)
    expect(indicator.quality).toBeGreaterThan(0)
    expect(indicator.observations).toBe(2)

    const domain = readJson(path.join(outDir, 'lookup', 'domain', '0.json')).items['evil-example.com']
    expect(domain.sources).toHaveLength(2)
    expect(domain.categories).toContain('phishing')
  })

  it('records source catalog health and redistribution exclusions', () => {
    const sources = readJson(path.join(outDir, 'sources.json'))
    const byId = new Map((sources as any[]).map((source) => [source.id, source]))
    const privateSource = must(byId.get('source-private') as any)
    expect(privateSource.redistribute).toBe(false)
    expect(privateSource.excluded).toBe(true)
    expect(privateSource.indicators).toBe(0)
    const beta = must(byId.get('source-beta') as any)
    expect(beta.status).toBe('degraded')
    const disabled = must(byId.get('source-disabled') as any)
    expect(disabled.status).toBe('disabled')
    const alpha = must(byId.get('source-alpha') as any)
    expect(alpha.indicators).toBeGreaterThan(0)
    expect(alpha.license).toBe('CC0-1.0')
  })

  it('respects --include-expired', () => {
    const expiredOut = path.join(root, 'out-expired')
    const result = runNode(buildArgs(inputDir, expiredOut, path.join(root, 'exports-expired'), ['--include-expired']))
    expect(result.status, result.stdout + result.stderr).toBe(0)
    const meta = readJson(path.join(expiredOut, 'meta.json'))
    expect(meta.counts.indicators).toBe(6)
    expect(meta.counts.active).toBe(5)
    const shard = readJson(path.join(expiredOut, 'lookup', 'cve', '0.json'))
    expect(shard.items['CVE-2023-1111'].status).toBe('expired')
  })

  it('respects the global indicator cap', () => {
    const cappedOut = path.join(root, 'out-capped')
    const result = runNode(buildArgs(inputDir, cappedOut, path.join(root, 'exports-capped'), ['--max-indicators', '2']))
    expect(result.status, result.stdout + result.stderr).toBe(0)
    const meta = readJson(path.join(cappedOut, 'meta.json'))
    expect(meta.counts.indicators).toBe(2)
    expect(meta.stats.caps.truncated).toBe(true)
  })

  it('rejects an empty observation set', () => {
    const emptyInput = writeCrawlInput(path.join(root, 'in-empty'), [], readFixture<unknown[]>('sample-sources.json'))
    const result = runNode(buildArgs(emptyInput, path.join(root, 'out-empty'), path.join(root, 'exports-empty')))
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('No usable observations')
  })

  it('is byte-for-byte deterministic for a fixed --now', () => {
    const first = snapshotTree(outDir)
    const secondOut = path.join(root, 'out-deterministic')
    const result = runNode(buildArgs(inputDir, secondOut, path.join(root, 'exports-deterministic')))
    expect(result.status, result.stdout + result.stderr).toBe(0)
    const second = snapshotTree(secondOut)
    expect(Object.keys(second)).toEqual(Object.keys(first))
    for (const file of Object.keys(first)) {
      expect(second[file], file).toBe(first[file])
    }
  })

  it('writes valid checksums for every file', () => {
    const manifest = readJson(path.join(outDir, 'checksums.json'))
    expect(manifest.algorithm).toBe('sha256')
    for (const file of listFiles(outDir)) {
      const relative = path.relative(outDir, file).split(path.sep).join('/')
      if (relative === 'checksums.json') continue
      expect(manifest.files[relative], relative).toBe(sha256(file))
    }
  })

  it('writes parsable release exports with manifest checksums', () => {
    const manifest = readJson(path.join(exportsDir, 'manifest.json'))
    expect(manifest.counts.indicators).toBe(5)
    expect(manifest.files).toHaveLength(6)
    expect(manifest.attribution.some((line: string) => line.includes('DB-IP'))).toBe(true)
    for (const entry of manifest.files) {
      const file = path.join(exportsDir, entry.path)
      expect(fs.existsSync(file), entry.path).toBe(true)
      expect(sha256(file)).toBe(entry.sha256)
      expect(fs.statSync(file).size).toBe(entry.bytes)
    }
    const jsonl = gunzipSync(fs.readFileSync(path.join(exportsDir, 'all.jsonl.gz')))
      .toString()
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line))
    expect(jsonl).toHaveLength(5)
    const stix = JSON.parse(gunzipSync(fs.readFileSync(path.join(exportsDir, 'stix-bundle.json.gz'))).toString())
    expect(stix.type).toBe('bundle')
    expect(stix.spec_version).toBe('2.1')
    expect(stix.objects.filter((object: any) => object.type === 'indicator')).toHaveLength(5)
    const misp = JSON.parse(gunzipSync(fs.readFileSync(path.join(exportsDir, 'misp-event.json.gz'))).toString())
    expect(misp.Event.Attribute).toHaveLength(5)
    expect(dirBytes(exportsDir)).toBeGreaterThan(0)
  })

  it('produces a dataset that passes strict verification', () => {
    const result = runNode([...VERIFY, '--dir', outDir, '--exports', exportsDir, '--log-level', 'warn'])
    expect(result.status, result.stdout + result.stderr).toBe(0)
  })

  it('verification fails on tampered artifacts', () => {
    const tampered = path.join(root, 'out-tampered')
    fs.cpSync(outDir, tampered, { recursive: true })
    const metaFile = path.join(tampered, 'meta.json')
    const meta = readJson(metaFile)
    meta.counts.indicators += 1
    fs.writeFileSync(metaFile, JSON.stringify(meta))
    const result = runNode([...VERIFY, '--dir', tampered, '--no-exports', '--log-level', 'silent'])
    expect(result.status, result.stdout + result.stderr).not.toBe(0)
  })

  it('verification fails on an invalid indicator value', () => {
    const tampered = path.join(root, 'out-bogon')
    fs.cpSync(outDir, tampered, { recursive: true })
    const shardFile = path.join(tampered, 'lookup', 'ipv4', '0.json')
    const shard = readJson(shardFile)
    const indicator = shard.items['1.2.3.4']
    indicator.value = '10.0.0.5'
    indicator.defanged = '10[.]0[.]0[.]5'
    shard.items = { '10.0.0.5': indicator }
    fs.writeFileSync(shardFile, JSON.stringify(shard))
    const result = runNode([...VERIFY, '--dir', tampered, '--no-exports', '--log-level', 'silent'])
    expect(result.status, result.stdout + result.stderr).not.toBe(0)
  })

  it('verification fails when checksums do not match', () => {
    const tampered = path.join(root, 'out-checksum')
    fs.cpSync(outDir, tampered, { recursive: true })
    const metaFile = path.join(tampered, 'meta.json')
    fs.writeFileSync(metaFile, fs.readFileSync(metaFile, 'utf8') + ' ')
    const result = runNode([...VERIFY, '--dir', tampered, '--no-exports', '--log-level', 'silent'])
    expect(result.status, result.stdout + result.stderr).not.toBe(0)
  })
})
