import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { afterAll, describe, expect, it } from 'vitest'

const roots: string[] = []
const SCRIPT = 'scripts/crawl/gate-sources.mjs'

function fixture(run: unknown, catalog: unknown = []): string {
  const directory = mkdtempSync(join(tmpdir(), 'pigioc-gate-'))
  roots.push(directory)
  writeFileSync(join(directory, 'run.json'), JSON.stringify(run))
  writeFileSync(join(directory, 'sources.json'), JSON.stringify(catalog))
  return directory
}

function gate(directory: string, args: string[] = []) {
  return spawnSync(process.execPath, [SCRIPT, '--dir', directory, ...args], { encoding: 'utf8' })
}

afterAll(() => {
  // temp dirs are outside the repository; OS cleans them eventually
})

const okRun = {
  schema: 1,
  totals: { records: 1500, sourcesOk: 9, sourcesGood: 9, sourcesFailed: 1, sourcesDegraded: 0 },
  sources: [
    { id: 'feed-a', status: 'ok', records: 400 },
    { id: 'feed-b', status: 'ok', records: 99 },
    { id: 'feed-c', status: 'ok', records: 90 },
    { id: 'feed-d', status: 'ok', records: 80 },
    { id: 'feed-e', status: 'ok', records: 70 },
    { id: 'flaky-c', status: 'failed', records: 0, error: 'timeout' },
    { id: 'skipped-d', status: 'skipped', records: 0 },
    { id: 'disabled-e', status: 'disabled', records: 0 },
  ],
}
const catalog = [
  { id: 'feed-a', redistribute: true },
  { id: 'feed-b', redistribute: false },
  { id: 'flaky-c', redistribute: false },
]

describe('source health gate', () => {
  it('passes a mostly healthy crawl', () => {
    const result = gate(fixture(okRun, catalog))
    expect(result.status).toBe(0)
    expect(result.stdout).toContain('passed')
  })

  it('blocks an empty crawl', () => {
    const result = gate(fixture({ ...okRun, totals: { records: 0, sourcesOk: 0, sourcesFailed: 0, sourcesDegraded: 0 }, sources: [] }, catalog))
    expect(result.status).toBe(1)
  })

  it('blocks mass failures', () => {
    const failing = {
      ...okRun,
      totals: { ...okRun.totals, records: 10 },
      sources: [
        { id: 'a', status: 'failed' },
        { id: 'b', status: 'failed' },
        { id: 'c', status: 'failed' },
        { id: 'd', status: 'failed' },
        { id: 'e', status: 'failed' },
        { id: 'f', status: 'failed' },
        { id: 'g', status: 'ok', records: 10 },
      ],
    }
    const result = gate(fixture(failing, catalog))
    expect(result.status).toBe(1)
    expect(result.stderr).toContain('failed')
  })

  it('blocks a mostly stale-cache (degraded) crawl', () => {
    const stale = {
      ...okRun,
      totals: { ...okRun.totals, records: 500 },
      sources: [
        { id: 'feed-a', status: 'degraded', records: 250 },
        { id: 'feed-b', status: 'degraded', records: 250 },
      ],
    }
    const result = gate(fixture(stale, catalog))
    expect(result.status).toBe(1)
    expect(result.stderr).toContain('degraded source ratio')
  })

  it('allows a small number of degraded sources', () => {
    const mostlyHealthy = {
      ...okRun,
      sources: [...okRun.sources, { id: 'partial', status: 'degraded', records: 5 }],
    }
    const result = gate(fixture(mostlyHealthy, catalog))
    expect(result.status).toBe(0)
  })

  it('blocks redistribution-enabled source failures beyond tolerance', () => {
    const sourceFailures = {
      ...okRun,
      totals: { ...okRun.totals, records: 500 },
      sources: [
        { id: 'feed-a', status: 'failed' },
        { id: 'feed-b', status: 'ok', records: 50 },
        { id: 'feed-c', status: 'failed' },
        { id: 'feed-d', status: 'ok', records: 50 },
        { id: 'feed-e', status: 'ok', records: 50 },
      ],
    }
    const sources = ['feed-a', 'feed-b', 'feed-c', 'feed-d', 'feed-e'].map((id) => ({ id, redistribute: true }))
    const result = gate(fixture(sourceFailures, sources), [
      '--max-failure-ratio',
      '1',
      '--max-failures',
      '5',
      '--max-redistribute-failures',
      '1',
    ])
    expect(result.status).toBe(1)
    expect(result.stderr).toContain('redistribution-enabled')
  })
})
