import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import {
  CATEGORIES,
  FORMATS,
  IOC_TYPES,
  MissingCredentialError,
  filterSources,
  loadSources,
  normalizeSource,
  redactSecrets,
  resolveSourceRuntime,
  validateSource,
} from '../../scripts/lib/source-config.mjs'

const CC0 = { name: 'CC0-1.0', url: 'https://creativecommons.org/publicdomain/zero/1.0/' }

function baseSource(overrides: Record<string, any> = {}) {
  return {
    id: 'example-source',
    name: 'Example Source',
    category: 'open-ioc',
    format: 'txt',
    url: 'https://example.org/feed.txt',
    redistribute: false,
    license: { name: 'Copyright (test)', url: 'https://example.org/terms' },
    ...overrides,
  }
}

function errorsOf(raw: Record<string, any>, context: Record<string, any> = {}) {
  return validateSource(raw, context)
}

const tempDirs: string[] = []

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
})

async function makeCatalog(files: Record<string, string>) {
  const root = await mkdtemp(path.join(tmpdir(), 'pigioc-sources-'))
  tempDirs.push(root)
  for (const [relPath, content] of Object.entries(files)) {
    const file = path.join(root, relPath)
    await mkdir(path.dirname(file), { recursive: true })
    await writeFile(file, content)
  }
  return root
}

const validYaml = (id: string, category = 'open-ioc', extra = '') => `id: ${id}
name: Source ${id}
category: ${category}
format: txt
url: https://example.org/${id}.txt
license:
  name: CC0-1.0
  url: https://creativecommons.org/publicdomain/zero/1.0/
redistribute: true
${extra}`

describe('source schema constants', () => {
  it('exposes the documented enums', () => {
    expect(CATEGORIES).toEqual(['open-ioc', 'cert', 'government', 'vendor', 'community', 'wechat', 'research'])
    expect(FORMATS).toContain('html-article')
    expect(FORMATS).toContain('wechat-rss')
    expect(IOC_TYPES).toContain('cidr')
  })
})

describe('validateSource', () => {
  it('accepts a minimal valid source and applies defaults', () => {
    const result = errorsOf(baseSource())
    expect(result.errors).toEqual([])
    expect(result.source).toMatchObject({
      id: 'example-source',
      enabled: true,
      redistribute: false,
      rateLimitMs: 1000,
      timeoutMs: 30000,
      retries: 2,
      maxRecords: 20000,
      compression: 'none',
    })
    expect(result.source.options).toEqual({})
  })

  it('accepts a redistributable CC0 source with attribution', () => {
    const result = errorsOf(
      baseSource({
        license: CC0,
        redistribute: true,
        attribution: 'Test attribution',
      }),
    )
    expect(result.errors).toEqual([])
    expect(result.source.redistribute).toBe(true)
  })

  it.each(['id', 'name', 'category', 'format', 'url', 'license'])('requires %s', (field) => {
    const source = baseSource()
    delete (source as any)[field]
    expect(errorsOf(source).errors.length).toBeGreaterThan(0)
  })

  it('rejects malformed ids, categories, formats and urls', () => {
    expect(errorsOf(baseSource({ id: 'Bad_ID' })).errors.join()).toMatch(/id must match/)
    expect(errorsOf(baseSource({ category: 'nope' })).errors.join()).toMatch(/category must be one of/)
    expect(errorsOf(baseSource({ format: 'nope' })).errors.join()).toMatch(/format must be one of/)
    expect(errorsOf(baseSource({ url: 'http://example.org/feed' })).errors.join()).toMatch(/https URL/)
    expect(errorsOf(baseSource({ url: 'not a url' })).errors.join()).toMatch(/https URL/)
    expect(errorsOf(baseSource({ homepage: 'http://example.org' })).errors.join()).toMatch(/homepage/)
  })

  it('validates licences and redistribution policy', () => {
    expect(errorsOf(baseSource({ license: { name: 'CC0-1.0' } })).errors.join()).toMatch(/license.url/)
    expect(errorsOf(baseSource({ redistribute: true })).errors.join()).toMatch(/licence that permits republication/)
    expect(
      errorsOf(
        baseSource({
          redistribute: true,
          license: { name: 'CC-BY-NC-SA-4.0', url: 'https://creativecommons.org/licenses/by-nc-sa/4.0/' },
        }),
      ).errors.join(),
    ).toMatch(/licence that permits republication/)
    expect(
      errorsOf(
        baseSource({
          redistribute: true,
          license: { name: 'CC-BY-4.0', url: 'https://creativecommons.org/licenses/by/4.0/' },
        }),
      ).errors.join(),
    ).toMatch(/attribution is required/)
    expect(
      errorsOf(
        baseSource({
          redistribute: true,
          license: { name: 'CC-BY-4.0', url: 'https://creativecommons.org/licenses/by/4.0/' },
          attribution: 'Example authors',
        }),
      ).errors,
    ).toEqual([])
    expect(
      errorsOf(
        baseSource({
          redistribute: true,
          license: { name: 'Licence Ouverte 2.0 (Etalab open licence)', url: 'https://www.etalab.gouv.fr/licence-ouverte-open-licence/' },
        }),
      ).errors.join(),
    ).toMatch(/attribution is required/)
    expect(
      errorsOf(
        baseSource({
          redistribute: true,
          license: { name: 'Open Government Licence', url: 'https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/' },
          attribution: 'Crown copyright',
        }),
      ).errors,
    ).toEqual([])
  })

  it('warns about missing explicit redistribution decisions', () => {
    const source = baseSource()
    delete (source as any).redistribute
    const result = errorsOf(source)
    expect(result.warnings.join()).toMatch(/redistribute is not set explicitly/)
    expect(result.source.redistribute).toBe(false)
  })

  it('validates language, tags, iocTypes and numeric tuning', () => {
    expect(errorsOf(baseSource({ language: 'not a language' })).errors.join()).toMatch(/language/)
    expect(errorsOf(baseSource({ language: 'zh-CN' })).errors).toEqual([])
    expect(errorsOf(baseSource({ tags: Array.from({ length: 21 }, (_, i) => `t${i}`) })).errors.join()).toMatch(/at most 20/)
    expect(errorsOf(baseSource({ tags: ['x'.repeat(41)] })).errors.join()).toMatch(/too long/)
    expect(errorsOf(baseSource({ iocTypes: ['ipv9'] })).errors.join()).toMatch(/iocTypes/)
    expect(errorsOf(baseSource({ rateLimitMs: -1 })).errors.join()).toMatch(/rateLimitMs/)
    expect(errorsOf(baseSource({ timeoutMs: 10 })).errors.join()).toMatch(/timeoutMs/)
    expect(errorsOf(baseSource({ retries: 99 })).errors.join()).toMatch(/retries/)
    expect(errorsOf(baseSource({ maxRecords: 0 })).errors.join()).toMatch(/maxRecords/)
    expect(errorsOf(baseSource({ compression: 'brotli' })).errors.join()).toMatch(/compression/)
    expect(errorsOf(baseSource({ encoding: 'definitely-not-a-charset' })).errors.join()).toMatch(/encoding/)
    expect(errorsOf(baseSource({ encoding: 'gbk' })).errors).toEqual([])
  })

  it('rejects credential headers in plain headers and validates auth blocks', () => {
    expect(errorsOf(baseSource({ headers: { Authorization: 'Bearer x' } })).errors.join()).toMatch(/must not contain credentials/)
    expect(errorsOf(baseSource({ headers: { Accept: 'text/plain' } })).errors).toEqual([])
    expect(errorsOf(baseSource({ auth: { env: 'api_key', header: 'X-Key' } })).errors.join()).toMatch(/auth.env/)
    expect(errorsOf(baseSource({ auth: { env: 'API_KEY' } })).errors.join()).toMatch(/auth.header/)
    expect(errorsOf(baseSource({ auth: { env: 'API_KEY', header: 'X-Key' } })).errors).toEqual([])
  })

  it('validates per-format options', () => {
    expect(errorsOf(baseSource({ format: 'txt', options: { unknown: 1 } })).errors.join()).toMatch(/not supported by format "txt"/)
    expect(errorsOf(baseSource({ format: 'html-list', options: {} })).errors.join()).toMatch(/itemSelector is required/)
    expect(
      errorsOf(baseSource({ format: 'html-list', options: { itemSelector: '.item', fetchArticles: true } })).warnings.join(),
    ).toMatch(/fetchArticles is enabled without maxArticles/)
    expect(
      errorsOf(baseSource({ format: 'html-article', options: {} })).errors.join(),
    ).toMatch(/options.urls must be a non-empty array/)
    expect(
      errorsOf(baseSource({ format: 'html-article', options: { urls: ['http://example.org/a'] } })).errors.join(),
    ).toMatch(/not an https URL/)
    expect(
      errorsOf(baseSource({ format: 'html-article', options: { urls: ['https://example.org/a'], articleContentSelector: 'article' } })).errors,
    ).toEqual([])
    expect(
      errorsOf(baseSource({ format: 'rss', options: { maxArticles: 500 } })).errors.join(),
    ).toMatch(/maxArticles/)
    expect(
      errorsOf(baseSource({ format: 'api', options: { itemsPath: 'data[*]', pagination: { type: 'page', param: 'page', start: 1, maxPages: 5 } } })).errors,
    ).toEqual([])
    expect(
      errorsOf(baseSource({ format: 'api', options: { pagination: { type: 'magic' } } })).errors.join(),
    ).toMatch(/pagination.type/)
    expect(
      errorsOf(baseSource({ format: 'csv', options: { columns: { value: 0, context: 2 } } })).errors,
    ).toEqual([])
    expect(
      errorsOf(baseSource({ format: 'csv', options: { columns: { value: 0, unknown: 1 } } })).errors.join(),
    ).toMatch(/not a supported field/)
  })

  it('rejects direct WeChat scraping and warns about disabled sources', () => {
    const wechat = baseSource({
      id: 'wechat-direct',
      category: 'wechat',
      format: 'wechat-rss',
      url: 'https://mp.weixin.qq.com/s/abc',
      options: { fetchArticles: true, maxArticles: 5 },
    })
    expect(errorsOf(wechat).errors.join()).toMatch(/mp\.weixin\.qq\.com/)
    const disabled = baseSource({ enabled: false })
    expect(errorsOf(disabled).warnings.join()).toMatch(/disabled source without notes/)
    expect(errorsOf(baseSource({ enabled: false, notes: 'blocked from CI' })).warnings).toEqual([])
  })

  it('validates category directories, duplicate ids and duplicate urls', () => {
    expect(errorsOf(baseSource(), { categoryDir: 'vendor' }).errors.join()).toMatch(/does not match directory/)
    expect(errorsOf(baseSource(), { seenIds: new Set(['example-source']) }).errors.join()).toMatch(/duplicate id/)
    expect(
      errorsOf(baseSource(), { seenUrls: new Map([['https://example.org/feed.txt', 'other-source']]) }).warnings.join(),
    ).toMatch(/already configured/)
  })

  it('accepts env templates in URLs but requires their shape to be https', () => {
    expect(
      errorsOf(baseSource({ url: 'https://api.example.org/${API_KEY}/recent.csv' })).errors,
    ).toEqual([])
    expect(errorsOf(baseSource({ url: 'http://api.example.org/${API_KEY}/recent.csv' })).errors.length).toBeGreaterThan(0)
  })
})

describe('normalizeSource', () => {
  it('merges defaults without mutating the input', () => {
    const raw = { id: 'x', tags: ['a'], headers: { Accept: 'x' } }
    const normalized = normalizeSource(raw as any)
    expect(normalized.tags).toEqual(['a'])
    expect(normalized.headers).toEqual({ Accept: 'x' })
    expect(normalized.enabled).toBe(true)
    expect(normalized.redistribute).toBe(false)
    expect(() => {
      normalized.tags.push('b')
    }).not.toThrow()
    expect(raw.tags).toEqual(['a'])
  })
})

describe('credentials and filters', () => {
  it('resolves auth headers and URL templates from the environment', () => {
    const source = {
      id: 'auth-source',
      url: 'https://api.example.org/v2/files/${API_TOKEN}/recent.csv',
      headers: { Accept: 'application/json' },
      auth: { env: 'OTHER_TOKEN', header: 'Auth-Key' },
    }
    const runtime = resolveSourceRuntime(source as any, { API_TOKEN: 'secret-a', OTHER_TOKEN: 'secret-b' })
    expect(runtime.url).toBe('https://api.example.org/v2/files/secret-a/recent.csv')
    expect(runtime.headers).toEqual({ Accept: 'application/json', 'Auth-Key': 'secret-b' })
    expect(runtime.secrets).toEqual(['secret-a', 'secret-b'])
  })

  it('throws MissingCredentialError when the environment is incomplete', () => {
    const source = { id: 'auth-source', url: 'https://api.example.org/feed' }
    expect(() => resolveSourceRuntime(source as any, {})).not.toThrow()
    const withTemplate = { id: 'auth-source', url: 'https://api.example.org/${TOKEN}/feed' }
    expect(() => resolveSourceRuntime(withTemplate as any, {})).toThrow(MissingCredentialError)
    const withAuth = { id: 'auth-source', url: 'https://api.example.org/feed', auth: { env: 'TOKEN', header: 'Auth-Key' } }
    try {
      resolveSourceRuntime(withAuth as any, {})
      expect.fail('should have thrown')
    } catch (error: any) {
      expect(error).toBeInstanceOf(MissingCredentialError)
      expect(error.envName).toBe('TOKEN')
      expect(error.sourceId).toBe('auth-source')
    }
  })

  it('redacts secrets from strings', () => {
    expect(redactSecrets('url https://x/secret-a/y secret-b', ['secret-a', 'secret-b'])).toBe(
      'url https://x/[redacted]/y [redacted]',
    )
    expect(redactSecrets('nothing', [])).toBe('nothing')
  })

  it('filters sources by id and category', () => {
    const sources = [
      { id: 'a', category: 'open-ioc' },
      { id: 'b', category: 'cert' },
      { id: 'c', category: 'vendor' },
    ]
    expect(filterSources(sources as any, { ids: ['a', 'c'] }).selected.map((s: any) => s.id)).toEqual(['a', 'c'])
    expect(filterSources(sources as any, { categories: ['cert'] }).selected.map((s: any) => s.id)).toEqual(['b'])
    const unknown = filterSources(sources as any, { ids: ['a', 'zzz'] })
    expect(unknown.unknownIds).toEqual(['zzz'])
    expect(filterSources(sources as any).selected).toHaveLength(3)
  })
})

describe('loadSources', () => {
  it('loads and validates a catalog directory', async () => {
    const root = await makeCatalog({
      'open-ioc/valid-one.yaml': validYaml('valid-one'),
      'cert/valid-two.yaml': validYaml('valid-two', 'cert'),
      'vendor/broken.yaml': 'id: [unclosed\n',
      'government/wrong-category.yaml': validYaml('wrong-category', 'open-ioc'),
      'research/duplicate.yaml': validYaml('valid-one', 'research'),
      'misc/ignored.yaml': 'not a source',
    })
    const loaded = await loadSources({ rootDir: root })
    expect(loaded.sources.map((source: any) => source.id)).toEqual(expect.arrayContaining(['valid-one', 'valid-two']))
    expect(loaded.entries).toHaveLength(5)
    expect(loaded.errors.length).toBeGreaterThan(0)
    expect(loaded.errors.join()).toMatch(/invalid YAML/)
    expect(loaded.errors.join()).toMatch(/does not match directory/)
    expect(loaded.errors.join()).toMatch(/duplicate id/)
  })

  it('returns an empty catalog for a missing root', async () => {
    const loaded = await loadSources({ rootDir: '/definitely/not/a/directory' })
    expect(loaded.sources).toEqual([])
    expect(loaded.entries).toEqual([])
    expect(loaded.errors).toEqual([])
  })
})
