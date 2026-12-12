import { mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { describe, expect, it } from 'vitest'

const SCRIPT = 'scripts/data/apply-curated.mjs'

function setup() {
  const root = mkdtempSync(join(tmpdir(), 'pigioc-curated-'))
  const crawl = join(root, 'crawl')
  const curated = join(root, 'curated')
  mkdirSync(crawl)
  mkdirSync(curated)
  writeFileSync(
    join(crawl, 'raw.ndjson'),
    JSON.stringify({ sourceId: 'feed-a', sourceCategory: 'open-ioc', value: '1.2.3.4', observedAt: '2026-01-01T00:00:00.000Z' }) + '\n',
  )
  writeFileSync(
    join(crawl, 'run.json'),
    JSON.stringify({
      schema: 1,
      startedAt: '2026-01-01T00:00:00.000Z',
      finishedAt: '2026-01-01T00:01:00.000Z',
      durationMs: 60000,
      sources: [{ id: 'feed-a', name: 'Feed A', category: 'open-ioc', status: 'ok', startedAt: '2026-01-01T00:00:00.000Z', finishedAt: '2026-01-01T00:00:30.000Z', records: 1, requests: 1, bytes: 10 }],
      totals: { records: 1, sourcesOk: 1, sourcesFailed: 0, sourcesDegraded: 0 },
      degraded: false,
    }),
  )
  writeFileSync(
    join(crawl, 'sources.json'),
    JSON.stringify([{ id: 'feed-a', name: 'Feed A', category: 'open-ioc', format: 'txt', enabled: true, redistribute: true, status: 'ok', license: 'MIT', licenseUrl: 'https://opensource.org/license/mit', attribution: 'A' }]),
  )
  writeFileSync(
    join(curated, 'sources.json'),
    JSON.stringify([{ id: 'curated-test', name: 'Curated test', category: 'research', redistribute: true, license: 'CC0-1.0', licenseUrl: 'https://creativecommons.org/publicdomain/zero/1.0/', attribution: 'Public report facts' }]),
  )
  writeFileSync(
    join(curated, 'observations.json'),
    JSON.stringify([{ sourceId: 'curated-test', sourceCategory: 'research', value: 'malicious.example', type: 'domain', observedAt: '2026-01-01T00:00:00.000Z' }]),
  )
  return { root, crawl, curated }
}

function run(crawl: string, curated: string) {
  return spawnSync(process.execPath, [SCRIPT, '--in', crawl, '--curated', curated], { encoding: 'utf8' })
}

describe('curated research overlay', () => {
  it('merges observations, source catalog and run health', () => {
    const { crawl, curated } = setup()
    const result = run(crawl, curated)
    expect(result.status).toBe(0)
    const raw = readFileSync(join(crawl, 'raw.ndjson'), 'utf8').trim().split('\n').map((line) => JSON.parse(line))
    expect(raw.map((row) => row.value)).toContain('malicious.example')
    const runJson = JSON.parse(readFileSync(join(crawl, 'run.json'), 'utf8'))
    expect(runJson.totals.records).toBe(2)
    expect(runJson.sources.map((source: { id: string }) => source.id)).toContain('curated-test')
    const sources = JSON.parse(readFileSync(join(crawl, 'sources.json'), 'utf8'))
    expect(sources.map((source: { id: string }) => source.id)).toContain('curated-test')
  })

  it('is idempotent and replaces previous curated rows', () => {
    const { crawl, curated } = setup()
    expect(run(crawl, curated).status).toBe(0)
    expect(run(crawl, curated).status).toBe(0)
    const raw = readFileSync(join(crawl, 'raw.ndjson'), 'utf8').trim().split('\n').map((line) => JSON.parse(line))
    expect(raw.filter((row) => row.sourceId === 'curated-test')).toHaveLength(1)
    const runJson = JSON.parse(readFileSync(join(crawl, 'run.json'), 'utf8'))
    expect(runJson.totals.records).toBe(2)
    const sources = JSON.parse(readFileSync(join(crawl, 'sources.json'), 'utf8'))
    expect(sources.filter((source: { id: string }) => source.id === 'curated-test')).toHaveLength(1)
  })

  it('rejects a curated source without attribution or redistribution permission', () => {
    const { crawl, curated } = setup()
    writeFileSync(join(curated, 'sources.json'), JSON.stringify([{ id: 'curated-test', name: 'Curated', category: 'research', redistribute: false }]))
    const result = run(crawl, curated)
    expect(result.status).toBe(1)
    expect(result.stderr).toContain('redistribute')
  })
})
