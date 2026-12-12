import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { makeCtx } from './helpers/ctx'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import {
  USAGE,
  columnWidths,
  crawlSource,
  formatRow,
  main,
  parseArgs,
  recordsToObservations,
  sourceCatalogEntry,
} from '../../scripts/crawl/run.mjs'
// @ts-ignore
import { main as validateMain } from '../../scripts/crawl/validate-sources.mjs'
// @ts-ignore
import { HttpCache } from '../../scripts/lib/cache.mjs'

const tempDirs: string[] = []
const silentLogger = { debug: () => {}, info: () => {}, warn: () => {}, error: () => {}, child: () => silentLogger }

async function tempDir(prefix = 'pigioc-run-') {
  const dir = await mkdtemp(path.join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
})

/** Capture writes to a fake stream. */
function captureStream() {
  const chunks: string[] = []
  return {
    stream: {
      write(text: string) {
        chunks.push(String(text))
        return true
      },
    },
    text: () => chunks.join(''),
  }
}

/** Minimal normalized source used with injected catalogs. */
function fakeSource(overrides: Record<string, any> = {}) {
  return {
    id: 'ok-source',
    name: 'OK Source',
    category: 'open-ioc',
    format: 'txt',
    url: 'https://fake.test/ok.txt',
    homepage: 'https://fake.test/',
    enabled: true,
    redistribute: true,
    license: { name: 'CC0-1.0', url: 'https://creativecommons.org/publicdomain/zero/1.0/' },
    attribution: 'test source',
    language: 'en',
    rateLimitMs: 0,
    timeoutMs: 5000,
    retries: 0,
    maxRecords: 20,
    compression: 'none',
    headers: {},
    tags: ['malware'],
    iocTypes: ['ipv4'],
    options: {},
    notes: undefined,
    ...overrides,
  }
}

/** Mock fetch: URL -> response descriptor or throw. */
function mockFetchFactory(routes: Record<string, any>) {
  const calls: string[] = []
  const fetchImpl = async (url: string) => {
    calls.push(String(url))
    const route = routes[String(url)]
    if (!route) throw new Error(`Unexpected fetch: ${url}`)
    if (typeof route === 'function') return route()
    if (route.error) throw new Error(route.error)
    return new Response(route.text ?? '', {
      status: route.status ?? 200,
      headers: route.headers ?? {},
    })
  }
  return { fetchImpl, calls }
}

describe('CLI parsing', () => {
  it('parses every documented flag', () => {
    const { options, errors } = parseArgs([
      '--source', 'a,b',
      '--source', 'c',
      '--category', 'cert,vendor',
      '--limit', '20',
      '--max-records', '100',
      '--concurrency', '6',
      '--source-timeout', '60000',
      '--strict',
      '--dry-run',
      '--no-cache',
      '--out-dir', 'out',
      '--cache-dir', 'cache',
      '--log-level', 'debug',
      '--source=inline',
    ])
    expect(errors).toEqual([])
    expect(options.sources).toEqual(['a', 'b', 'c', 'inline'])
    expect(options.categories).toEqual(['cert', 'vendor'])
    expect(options).toMatchObject({
      limit: 20,
      maxRecords: 100,
      concurrency: 6,
      sourceTimeout: 60000,
      strict: true,
      dryRun: true,
      useCache: false,
      outDir: 'out',
      cacheDir: 'cache',
      logLevel: 'debug',
    })
  })

  it('supports --help and rejects bad input', () => {
    expect(parseArgs(['--help']).options.help).toBe(true)
    expect(parseArgs(['--limit', 'abc']).errors.join()).toMatch(/--limit expects an integer/)
    expect(parseArgs(['--limit', '0']).errors.join()).toMatch(/--limit expects an integer/)
    expect(parseArgs(['--concurrency', '99']).errors.join()).toMatch(/--concurrency/)
    expect(parseArgs(['--log-level', 'shout']).errors.join()).toMatch(/--log-level/)
    expect(parseArgs(['--category', 'nope']).errors.join()).toMatch(/unknown category/)
    expect(parseArgs(['--bogus']).errors.join()).toMatch(/unknown option/)
    expect(parseArgs(['stray']).errors.join()).toMatch(/unexpected argument/)
    expect(parseArgs(['--strict=yes']).errors.join()).toMatch(/does not take a value/)
    expect(parseArgs(['--source']).errors.join()).toMatch(/requires a value/)
  })

  it('formats summary tables', () => {
    expect(formatRow(['a', 'b'], [3, 4])).toBe('a    b')
    expect(columnWidths(['source', 'status'], [['abc', 'ok']])).toEqual([6, 6])
  })
})

describe('recordsToObservations', () => {
  const context = {
    sourceId: 'test-source',
    sourceCategory: 'open-ioc',
    sourceUrl: 'https://example.org/',
    feedUrl: 'https://example.org/feed',
    observedAt: '2026-01-01T00:00:00.000Z',
    cap: 10,
  }

  it('builds contract-shaped observations', () => {
    const { observations } = recordsToObservations(
      [
        {
          value: '45.155.205.233',
          type: 'ipv4',
          tags: ['C2', 'c2'],
          categories: ['other'],
          family: 'Emotet',
          cves: ['cve-2024-3400', 'not-a-cve'],
          context: 'a'.repeat(400),
          confidenceHint: 150,
          firstSeen: '2026-01-01',
          lastSeen: 'not-a-date',
        },
      ],
      context,
    )
    expect(observations).toHaveLength(1)
    const observation = observations[0] as any
    expect(observation).toMatchObject({
      sourceId: 'test-source',
      sourceCategory: 'open-ioc',
      sourceUrl: 'https://example.org/',
      feedUrl: 'https://example.org/feed',
      value: '45.155.205.233',
      type: 'ipv4',
      observedAt: '2026-01-01T00:00:00.000Z',
      family: 'Emotet',
      confidenceHint: 100,
    })
    expect(observation.categories).toEqual(expect.arrayContaining(['c2']))
    expect(observation.categories).not.toContain('other')
    expect(observation.cves).toEqual(['CVE-2024-3400'])
    expect(observation.context.length).toBeLessThanOrEqual(300)
    expect(observation.firstSeen).toBe('2026-01-01T00:00:00.000Z')
    expect(observation).not.toHaveProperty('lastSeen')
  })

  it('deduplicates, drops invalid entries and enforces caps', () => {
    const { observations, duplicates, invalid, capped } = recordsToObservations(
      [
        { value: '45.155.205.233' },
        { value: '45[.]155[.]205[.]233' },
        { value: '' },
        { value: '   ' },
        { value: 42 },
        { value: '1.1.1.1' },
        { value: '8.8.8.8' },
      ],
      { ...context, cap: 2 },
    )
    expect(observations.map((observation: any) => observation.value)).toEqual(['45.155.205.233', '1.1.1.1'])
    expect(duplicates).toBe(1)
    expect(invalid).toBe(3)
    expect(capped).toBe(true)
  })

  it('redacts credentials from feed URLs', () => {
    const { observations } = recordsToObservations(
      [{ value: '1.2.3.4', feedUrl: 'https://api.example.org/v2/secret-key/feed' }],
      { ...context, secrets: ['secret-key'] },
    )
    expect((observations[0] as any).feedUrl).toBe('https://api.example.org/v2/[redacted]/feed')
  })

  it('omits unknown type hints but keeps the value', () => {
    const { observations } = recordsToObservations([{ value: '1.2.3.4', type: 'bogus' }], context)
    expect(observations[0]).not.toHaveProperty('type')
  })
})

describe('sourceCatalogEntry', () => {
  it('builds IntelSourceInfo-compatible entries with health', () => {
    const entry = sourceCatalogEntry(fakeSource({ notes: 'note text', iocTypes: ['ipv4'], tags: ['malware'] }), {
      id: 'ok-source',
      status: 'ok',
      startedAt: '2026-01-01T00:00:00.000Z',
      finishedAt: '2026-01-01T00:00:10.000Z',
      records: 7,
      requests: 1,
      bytes: 100,
    })
    expect(entry).toMatchObject({
      id: 'ok-source',
      name: 'OK Source',
      category: 'open-ioc',
      format: 'txt',
      redistribute: true,
      enabled: true,
      status: 'ok',
      indicators: 7,
      homepage: 'https://fake.test/',
      feedUrl: 'https://fake.test/ok.txt',
      language: 'en',
      license: { name: 'CC0-1.0', url: 'https://creativecommons.org/publicdomain/zero/1.0/' },
      licenseUrl: 'https://creativecommons.org/publicdomain/zero/1.0/',
      attribution: 'test source',
      lastRun: '2026-01-01T00:00:00.000Z',
      lastSuccess: '2026-01-01T00:00:10.000Z',
    })
    expect(entry.tags).toEqual(['malware'])
    expect(entry.iocTypes).toEqual(['ipv4'])
    expect(entry.notes).toBe('note text')
  })

  it('defaults disabled and redistribution-excluded statuses', () => {
    expect(sourceCatalogEntry(fakeSource({ enabled: false }), undefined).status).toBe('disabled')
    expect(sourceCatalogEntry(fakeSource({ redistribute: false }), undefined).status).toBe('skipped')
    expect(sourceCatalogEntry(fakeSource({ redistribute: false }), undefined).redistribute).toBe(false)
  })
})

describe('crawlSource', () => {
  const options = parseArgs([]).options
  const env = {}

  async function runSource(source: Record<string, any>, routes: Record<string, any>, extra: Record<string, any> = {}) {
    const cache = new HttpCache({ dir: await tempDir('pigioc-cache-'), logger: silentLogger })
    const { fetchImpl, calls } = mockFetchFactory(routes)
    const result = await crawlSource(source, {
      cache,
      logger: silentLogger,
      options,
      env,
      now: () => new Date('2026-01-01T00:00:00.000Z'),
      signal: new AbortController().signal,
      fetchImpl,
      ...extra,
    })
    return { result, calls }
  }

  it('crawls a working source and normalizes observations', async () => {
    const { result, calls } = await runSource(fakeSource(), {
      'https://fake.test/ok.txt': { text: '# blocklist\n45.155.205.233\n91.240.118.172\n' },
    })
    expect(calls).toEqual(['https://fake.test/ok.txt'])
    expect(result.status.status).toBe('ok')
    expect(result.status.records).toBe(2)
    expect(result.status.requests).toBe(1)
    expect(result.observations[0]).toMatchObject({
      sourceId: 'ok-source',
      value: '45.155.205.233',
      type: 'ipv4',
      categories: ['malware'],
    })
  })

  it('reports disabled sources without network access', async () => {
    const { result, calls } = await runSource(fakeSource({ enabled: false }), {})
    expect(result.status.status).toBe('disabled')
    expect(result.status.records).toBe(0)
    expect(calls).toEqual([])
  })

  it('skips sources whose credentials are not configured', async () => {
    const { result, calls } = await runSource(
      fakeSource({ auth: { env: 'MISSING_TOKEN', header: 'Auth-Key' } }),
      { 'https://fake.test/ok.txt': { text: '1.2.3.4\n' } },
    )
    expect(result.status.status).toBe('skipped')
    expect(result.status.error).toMatch(/MISSING_TOKEN/)
    expect(calls).toEqual([])
  })

  it('marks a source failed when the primary fetch fails', async () => {
    const { result } = await runSource(fakeSource(), {
      'https://fake.test/ok.txt': () =>
        Promise.resolve(new Response('boom', { status: 500 })),
    })
    expect(result.status.status).toBe('failed')
    expect(result.status.error).toMatch(/HTTP 500/)
    expect(result.observations).toEqual([])
  })

  it('marks an empty-but-valid payload as degraded', async () => {
    const { result } = await runSource(fakeSource(), {
      'https://fake.test/ok.txt': { text: '# only comments\n' },
    })
    expect(result.status.status).toBe('degraded')
    expect(result.status.error).toBeTruthy()
  })

  it('uses the configured per-source timeout', async () => {
    const hang = (_url: string, init: any) =>
      new Promise((_resolve, reject) => {
        const fail = () => {
          const error = new Error('aborted')
          error.name = 'AbortError'
          reject(error)
        }
        if (init.signal?.aborted) return fail()
        init.signal?.addEventListener('abort', fail, { once: true })
      })
    const cache = new HttpCache({ dir: await tempDir('pigioc-cache-'), logger: silentLogger })
    const result = await crawlSource(fakeSource({ timeoutMs: 5000 }), {
      cache,
      logger: silentLogger,
      options: { ...options, sourceTimeout: 30 },
      env,
      now: () => new Date('2026-01-01T00:00:00.000Z'),
      signal: new AbortController().signal,
      fetchImpl: hang as any,
    })
    expect(result.status.status).toBe('failed')
    expect(result.status.error).toMatch(/timeout/)
  })
})

describe('main orchestration', () => {
  function writeTo(streamObj: any) {
    return { write: (text: string) => streamObj.stream.write(text) }
  }

  async function runMain(argv: string[], sources: any[], routes: Record<string, any>, extra: Record<string, any> = {}) {
    const cwd = await tempDir('pigioc-main-')
    const stdout = captureStream()
    const stderr = captureStream()
    const { fetchImpl, calls } = mockFetchFactory(routes)
    const code = await main(argv, {
      cwd,
      env: {},
      stdout: stdout.stream,
      stderr: stderr.stream,
      fetchImpl,
      now: () => new Date('2026-01-01T00:00:00.000Z'),
      sources,
      ...extra,
    })
    void writeTo
    return { code, cwd, stdout: stdout.text(), stderr: stderr.text(), calls }
  }

  it('writes the .crawl-output hand-off contract', async () => {
    const sources = [
      fakeSource(),
      fakeSource({ id: 'second-source', name: 'Second', url: 'https://fake.test/second.txt', tags: ['botnet'] }),
    ]
    const { code, cwd, stdout } = await runMain(
      [],
      sources,
      {
        'https://fake.test/ok.txt': { text: '45.155.205.233\n' },
        'https://fake.test/second.txt': { text: 'evil.test-domain.top\n' },
      },
    )
    expect(code).toBe(0)
    expect(stdout).toContain('Pig IOC crawl')
    const raw = (await readFile(path.join(cwd, '.crawl-output/raw.ndjson'), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line))
    expect(raw.length).toBeGreaterThanOrEqual(2)
    for (const observation of raw) {
      expect(typeof observation.sourceId).toBe('string')
      expect(typeof observation.value).toBe('string')
      expect(new Date(observation.observedAt).toISOString()).toBe(observation.observedAt)
    }
    const runSummary = JSON.parse(await readFile(path.join(cwd, '.crawl-output/run.json'), 'utf8'))
    expect(runSummary).toMatchObject({ schema: 1, degraded: false })
    expect(runSummary.sources).toHaveLength(2)
    expect(runSummary.totals).toMatchObject({ sourcesOk: 2, sourcesFailed: 0, sourcesDegraded: 0 })
    expect(runSummary.totals.records).toBeGreaterThanOrEqual(2)
    const catalog = JSON.parse(await readFile(path.join(cwd, '.crawl-output/sources.json'), 'utf8'))
    expect(Array.isArray(catalog)).toBe(true)
    expect(catalog).toHaveLength(2)
    expect(catalog[0]).toMatchObject({ id: 'ok-source', status: 'ok', redistribute: true, feedUrl: 'https://fake.test/ok.txt' })
    expect(catalog[0].license).toMatchObject({ name: 'CC0-1.0' })
  })

  it('fails the run in strict mode when a source fails', async () => {
    const sources = [fakeSource(), fakeSource({ id: 'broken-source', url: 'https://fake.test/broken.txt' })]
    const { code, cwd, stderr } = await runMain(['--strict'], sources, {
      'https://fake.test/ok.txt': { text: '45.155.205.233\n' },
      'https://fake.test/broken.txt': () => Promise.resolve(new Response('bad gateway', { status: 502 })),
    })
    expect(code).toBe(1)
    expect(stderr).toContain('strict mode')
    const runSummary = JSON.parse(await readFile(path.join(cwd, '.crawl-output/run.json'), 'utf8'))
    expect(runSummary.degraded).toBe(true)
    expect(runSummary.sources.find((source: any) => source.id === 'broken-source').status).toBe('failed')
  })

  it('does not fail strict mode on skipped credential sources', async () => {
    const sources = [fakeSource({ auth: { env: 'MISSING_TOKEN', header: 'Auth-Key' } })]
    const { code, cwd } = await runMain(['--strict'], sources, {})
    expect(code).toBe(0)
    const runSummary = JSON.parse(await readFile(path.join(cwd, '.crawl-output/run.json'), 'utf8'))
    expect(runSummary.sources[0].status).toBe('skipped')
  })

  it('prints a plan and performs no network/writes for --dry-run', async () => {
    const cwd = await tempDir('pigioc-dry-')
    const stdout = captureStream()
    const stderr = captureStream()
    const { fetchImpl, calls } = mockFetchFactory({})
    const code = await main(['--dry-run'], {
      cwd,
      env: {},
      stdout: stdout.stream,
      stderr: stderr.stream,
      fetchImpl,
      sources: [fakeSource()],
    })
    expect(code).toBe(0)
    expect(stdout.text()).toContain('dry run')
    expect(stdout.text()).toContain('ok-source')
    expect(calls).toEqual([])
    expect(existsSync(path.join(cwd, '.crawl-output'))).toBe(false)
  })

  it('rejects unknown source ids and empty selections', async () => {
    const unknown = await runMain(['--source', 'nope'], [fakeSource()], {})
    expect(unknown.code).toBe(1)
    expect(unknown.stderr).toMatch(/unknown source id/)
    const none = await runMain(['--category', 'cert'], [fakeSource()], {})
    expect(none.code).toBe(1)
    expect(none.stderr).toMatch(/no sources matched/)
  })

  it('shows usage on --help and on invalid flags', async () => {
    const help = await runMain(['--help'], [fakeSource()], {})
    expect(help.code).toBe(0)
    expect(help.stdout).toContain('Pig IOC crawler')
    expect(USAGE).toContain('--strict')
    const bad = await runMain(['--limit', 'zero'], [fakeSource()], {})
    expect(bad.code).toBe(1)
    expect(bad.stderr).toContain('--limit')
  })

  it('enforces the global --max-records cap', async () => {
    const sources = [
      fakeSource({ maxRecords: 50 }),
      fakeSource({ id: 'second-source', url: 'https://fake.test/second.txt', maxRecords: 50 }),
    ]
    const { code, cwd } = await runMain(['--max-records', '3'], sources, {
      'https://fake.test/ok.txt': { text: '1.1.1.1\n1.1.1.2\n1.1.1.3\n' },
      'https://fake.test/second.txt': { text: '8.8.8.1\n8.8.8.2\n8.8.8.3\n' },
    })
    expect(code).toBe(0)
    const lines = (await readFile(path.join(cwd, '.crawl-output/raw.ndjson'), 'utf8')).trim().split('\n')
    expect(lines).toHaveLength(3)
  })

  it('honours --limit as a per-source record cap', async () => {
    const sources = [
      fakeSource({ maxRecords: 50 }),
      fakeSource({ id: 'second-source', url: 'https://fake.test/second.txt', maxRecords: 50 }),
    ]
    const { cwd } = await runMain(['--limit', '1'], sources, {
      'https://fake.test/ok.txt': { text: '1.1.1.1\n1.1.1.2\n' },
      'https://fake.test/second.txt': { text: '8.8.8.1\n8.8.8.2\n' },
    })
    const lines = (await readFile(path.join(cwd, '.crawl-output/raw.ndjson'), 'utf8')).trim().split('\n')
    expect(lines).toHaveLength(2)
  })

  it('writes an empty raw.ndjson when every source is disabled', async () => {
    const { code, cwd } = await runMain([], [fakeSource({ enabled: false })], {})
    expect(code).toBe(0)
    expect(await readFile(path.join(cwd, '.crawl-output/raw.ndjson'), 'utf8')).toBe('')
    const runSummary = JSON.parse(await readFile(path.join(cwd, '.crawl-output/run.json'), 'utf8'))
    expect(runSummary.sources[0].status).toBe('disabled')
    expect(runSummary.totals.records).toBe(0)
  })
})

describe('validate-sources CLI', () => {
  const validYaml = `id: sample-source
name: Sample Source
category: open-ioc
format: txt
url: https://example.org/feed.txt
license:
  name: CC0-1.0
  url: https://creativecommons.org/publicdomain/zero/1.0/
redistribute: true
attribution: Sample
`

  it('validates a catalog and prints a summary', async () => {
    const root = await tempDir('pigioc-catalog-')
    await mkdir(path.join(root, 'open-ioc'), { recursive: true })
    await writeFile(path.join(root, 'open-ioc/sample-source.yaml'), validYaml)
    const stdout = captureStream()
    const stderr = captureStream()
    const code = await validateMain(['--root', root], { stdout: stdout.stream, stderr: stderr.stream })
    expect(code).toBe(0)
    expect(stdout.text()).toContain('OK: 1 source files validated')
    expect(stdout.text()).toContain('sample-source')
  })

  it('fails on invalid sources and supports --json', async () => {
    const root = await tempDir('pigioc-catalog-bad-')
    await mkdir(path.join(root, 'open-ioc'), { recursive: true })
    await writeFile(path.join(root, 'open-ioc/broken.yaml'), 'id: Broken_ID\nname: Broken\n')
    const stdout = captureStream()
    const stderr = captureStream()
    const code = await validateMain(['--root', root, '--json'], { stdout: stdout.stream, stderr: stderr.stream })
    expect(code).toBe(1)
    const report = JSON.parse(stdout.text())
    expect(report.errors.length).toBeGreaterThan(0)
    expect(report.summary.errors).toBeGreaterThan(0)
  })

  it('fails when the catalog root does not exist and validates its own flags', async () => {
    const stdout = captureStream()
    const stderr = captureStream()
    const code = await validateMain(['--root', '/definitely/not/a/catalog'], {
      stdout: stdout.stream,
      stderr: stderr.stream,
    })
    expect(code).toBe(1)
    expect(stderr.text()).toMatch(/no source YAML files found/)
    const badFlag = await validateMain(['--nope'], { stdout: stdout.stream, stderr: stderr.stream })
    expect(badFlag).toBe(1)
    const help = captureStream()
    expect(await validateMain(['--help'], { stdout: help.stream, stderr: stderr.stream })).toBe(0)
    expect(help.text()).toContain('source catalog validator')
  })

  it('renders the catalog table for the real repository catalog', async () => {
    const stdout = captureStream()
    const stderr = captureStream()
    const code = await validateMain([], {
      cwd: process.cwd(),
      stdout: stdout.stream,
      stderr: stderr.stream,
    })
    expect(code).toBe(0)
    expect(stdout.text()).toContain('Pig IOC source catalog validation')
    expect(stdout.text()).toMatch(/sources: \d+ total/)
  })
})

describe('parser context helper sanity', () => {
  it('builds a usable mocked context', async () => {
    const ctx = makeCtx({ payload: 'data' })
    expect(ctx.primary?.text).toBe('data')
    await expect(ctx.fetch('https://unknown.example.org')).rejects.toThrow(/unexpected fetch/)
  })
})
