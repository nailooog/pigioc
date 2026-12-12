import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { makeCtx } from './helpers/ctx'
// @ts-ignore -- plain Node ESM crawler modules (no type declarations)
import * as txt from '../../scripts/lib/parsers/txt.mjs'
// @ts-ignore
import * as hosts from '../../scripts/lib/parsers/hosts.mjs'
// @ts-ignore
import * as csv from '../../scripts/lib/parsers/csv.mjs'
// @ts-ignore
import * as json from '../../scripts/lib/parsers/json.mjs'
// @ts-ignore
import * as rss from '../../scripts/lib/parsers/rss.mjs'
// @ts-ignore
import * as atom from '../../scripts/lib/parsers/atom.mjs'
// @ts-ignore
import * as stix from '../../scripts/lib/parsers/stix.mjs'
// @ts-ignore
import * as misp from '../../scripts/lib/parsers/misp.mjs'
// @ts-ignore
import * as htmlList from '../../scripts/lib/parsers/html-list.mjs'
// @ts-ignore
import * as htmlArticle from '../../scripts/lib/parsers/html-article.mjs'
// @ts-ignore
import * as wechatRss from '../../scripts/lib/parsers/wechat-rss.mjs'
// @ts-ignore
import * as api from '../../scripts/lib/parsers/api.mjs'
// @ts-ignore
import { PARSERS, FORMAT_LIST, getParser, parserNeedsPrimary, parseSource } from '../../scripts/lib/parsers/index.mjs'
// @ts-ignore
import { ParseError } from '../../scripts/lib/parsers/common.mjs'

/** Read a text fixture relative to `tests/crawl/fixtures`. */
function fixture(relativePath: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${relativePath}`, import.meta.url)), 'utf8')
}

/** Read a binary fixture relative to `tests/crawl/fixtures`. */
function fixtureBuffer(relativePath: string): Buffer {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${relativePath}`, import.meta.url)))
}

interface Record0 {
  value: string
  type?: string
  categories?: string[]
  tags?: string[]
  family?: string
  cves?: string[]
  context?: string
  firstSeen?: string
  lastSeen?: string
  confidenceHint?: number
  feedUrl?: string
}

const values = (records: Record0[]) => records.map((record) => record.value)
const byType = (records: Record0[], type: string) => records.filter((record) => record.type === type)

describe('parser registry', () => {
  it('registers every documented format', () => {
    expect(FORMAT_LIST.sort()).toEqual(
      ['api', 'atom', 'csv', 'hosts', 'html-article', 'html-list', 'json', 'misp', 'rss', 'stix', 'txt', 'wechat-rss'].sort(),
    )
    expect(Object.keys(PARSERS)).toHaveLength(12)
    expect(parseSource).toBeTypeOf('function')
    expect(getParser('txt')).toBe(txt)
    expect(getParser('nope')).toBeNull()
  })

  it('declares which parsers need the primary payload', () => {
    expect(parserNeedsPrimary('txt')).toBe(true)
    expect(parserNeedsPrimary('json')).toBe(true)
    expect(parserNeedsPrimary('stix')).toBe(true)
    expect(parserNeedsPrimary('misp')).toBe(true)
    expect(parserNeedsPrimary('api')).toBe(false)
    expect(parserNeedsPrimary('html-article')).toBe(false)
    expect(parserNeedsPrimary('unknown')).toBe(true)
  })

  it('exposes meta labels', () => {
    expect(txt.meta.label).toBe('txt')
    expect(atom.meta.label).toBe('atom')
    expect(wechatRss.meta.label).toBe('wechat-rss')
  })
})

describe('txt parser', () => {
  it('parses commented plain-text blocklists', async () => {
    const ctx = makeCtx({ payload: fixture('txt/feodo.txt'), source: { tags: ['c2', 'botnet'] } })
    const records = (await txt.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['162.243.103.246', '178.62.3.223', '27.133.154.218'])
    expect(records[0]!.type).toBe('ipv4')
    expect(records[0]!.categories).toEqual(expect.arrayContaining(['c2', 'botnet']))
  })

  it('handles inline comments, tags columns and defanged lines', async () => {
    const ctx = makeCtx({ payload: fixture('txt/blocklistde.txt'), source: { tags: ['bruteforce'] } })
    const records = (await txt.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['1.1.220.166', '1.116.125.33', '1.117.204.155'])
    expect(records[1]!.context).toMatch(/ssh brute force/)
    expect(records[1]!.categories).toEqual(expect.arrayContaining(['bruteforce']))

    const defanged = makeCtx({ payload: fixture('txt/defanged.txt') })
    const defangedRecords = (await txt.parse(defanged)) as Record0[]
    // The txt parser preserves the source representation (defanged strings),
    // the pipeline normalizes them later; type hints are still accurate.
    expect(values(defangedRecords)).toEqual(
      expect.arrayContaining(['hxxps://malware[.]test-domain[.]org/payload.exe', 'evil-domain[.]top', '185[.]220[.]101[.]5', 'CVE-2024-3400']),
    )
    expect(defangedRecords.find((record) => record.type === 'url')!.value).toContain('hxxps')
  })

  it('supports valueColumn/tagsColumn/delimiter options', async () => {
    const ctx = makeCtx({
      payload: 'junk\n1.2.3.4,ssh,bruteforce\n5.6.7.8,ftp,scanner\n',
      source: { tags: [] },
      options: { delimiter: ',', valueColumn: 0, tagsColumn: 1 },
    })
    const records = (await txt.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['1.2.3.4', '5.6.7.8'])
    expect(records[0]!.tags).toContain('ssh')
  })

  it('supports skipLines and CIDR netsets', async () => {
    const ctx = makeCtx({ payload: fixture('txt/firehol.netset') })
    const records = (await txt.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['1.0.0.0/24', '1.2.3.4']))
    expect(byType(records, 'cidr')).toHaveLength(1)
  })

  it('fails with a descriptive error on a payload without indicators', async () => {
    const ctx = makeCtx({ payload: '# only comments\n\nno indicators here\n' })
    await expect(txt.parse(ctx)).rejects.toBeInstanceOf(ParseError)
  })
})

describe('hosts parser', () => {
  it('extracts hostnames from sink-address rows', async () => {
    const ctx = makeCtx({ payload: fixture('hosts/hosts.txt') })
    const records = (await hosts.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['malware.test-domain.top', 'phishing.test-domain.top', 'another.test-domain.top'])
    expect(records.every((record) => record.type === 'domain')).toBe(true)
    expect(records[1]!.context).toMatch(/credential harvesting/)
  })

  it('fails on a file without hostnames', async () => {
    await expect(hosts.parse(makeCtx({ payload: '# nothing\n' }))).rejects.toBeInstanceOf(ParseError)
  })
})

describe('csv parser', () => {
  it('recovers a commented header row (abuse.ch SSLBL style)', async () => {
    const ctx = makeCtx({
      payload: fixture('csv/sslbl.csv'),
      options: { columns: { value: 'SHA1', firstSeen: 'Listingdate', context: 'Listingreason' } },
    })
    const records = (await csv.parse(ctx)) as Record0[]
    expect(records).toHaveLength(2)
    expect(records[0]!.type).toBe('sha1')
    expect(records[0]!.firstSeen).toBe('2026-12-02T10:33:06.000Z')
    expect(records[0]!.context).toMatch(/Malware C2/)
  })

  it('infers headerless column roles (TweetFeed CSV)', async () => {
    const ctx = makeCtx({ payload: fixture('csv/tweetfeed.csv') })
    const records = (await csv.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(
      expect.arrayContaining([
        'antiaginbsgbank.com',
        'https://antiaginbsgbank.com',
        'fa374b64a6b99e2c4addf32811e54d4e3eacf5e51c9d7661dbc2e0537185fbf6',
      ]),
    )
    expect(records.some((record) => record.firstSeen?.startsWith('2026-12-12'))).toBe(true)
  })

  it('parses quoted CSV and auto-detects the delimiter', async () => {
    const ctx = makeCtx({ payload: fixture('csv/quoted.csv') })
    const records = (await csv.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['1.2.3.4', 'evil.test-domain.top'])
    expect(records[0]!.context).toMatch(/quoted/)
    expect(records[1]!.categories).toEqual(expect.arrayContaining(['phishing']))

    const semicolon = makeCtx({ payload: fixture('csv/semicolon.csv') })
    const semicolonRecords = (await csv.parse(semicolon)) as Record0[]
    expect(values(semicolonRecords)).toEqual(['45.1.2.3', '45.1.2.4'])
    expect(semicolonRecords[0]!.tags).toEqual(expect.arrayContaining(['ssh', 'ftp']))
  })

  it('supports numeric column mappings', async () => {
    const ctx = makeCtx({
      payload: 'a,b,c\n1.2.3.4,2026-01-01,some context\n',
      options: { columns: { value: 0, firstSeen: 1, context: 2 } },
    })
    const records = (await csv.parse(ctx)) as Record0[]
    expect(records[0]).toMatchObject({ value: '1.2.3.4', context: 'some context' })
  })

  it('fails when no indicator column can be found', async () => {
    await expect(csv.parse(makeCtx({ payload: 'foo,bar\nbaz,qux\n' }))).rejects.toBeInstanceOf(ParseError)
  })

  it('exposes the tokenizer for reuse/tests', () => {
    expect(csv.tokenizeCsv('a,"b,c",d\n1,2,3', ',')).toEqual([
      ['a', 'b,c', 'd'],
      ['1', '2', '3'],
    ])
    expect(csv.sniffDelimiter(['a;b;c', '1;2;3'])).toBe(';')
  })
})

describe('json parser', () => {
  it('parses an array of objects with a field mapping', async () => {
    const ctx = makeCtx({
      payload: fixture('json/feodo.json'),
      options: {
        itemsPath: '$',
        fields: { value: 'ip_address', family: 'malware', firstSeen: 'first_seen', lastSeen: 'last_online', context: 'status' },
      },
    })
    const records = (await json.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['162.243.103.246', '50.16.16.211'])
    expect(records[0]!.family).toBe('Emotet')
    expect(records[0]!.firstSeen).toBe('2022-06-04T21:24:53.000Z')
  })

  it('resolves nested itemsPath with wildcards and field aliases', async () => {
    const ctx = makeCtx({
      payload: fixture('json/wrapped.json'),
      options: {
        itemsPath: 'data.items[*]',
        fields: { value: 'indicator', category: 'threat_type', family: 'malware_printable', firstSeen: 'first_seen', confidence: 'confidence_level', tags: 'tags' },
      },
    })
    const records = (await json.parse(ctx)) as Record0[]
    // Field values are preserved as published (the second one is defanged).
    expect(values(records)).toEqual(['evil-c2.test-domain.top', 'hxxps://bad[.]test-domain[.]top/x'])
    expect(records[1]!.type).toBe('url')
    expect(records[0]!.categories).toEqual(expect.arrayContaining(['c2']))
    expect(records[0]!.family).toBe('Dridex')
    expect(records[0]!.confidenceHint).toBe(75)
  })

  it('parses plain string arrays and applies heuristics', async () => {
    const ctx = makeCtx({ payload: fixture('json/plain-array.json') })
    const records = (await json.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['1.2.3.4', 'evil.test-domain.top']))
    expect(values(records)).not.toContain('not an indicator at all')
  })

  it('parses the CISA KEV shape', async () => {
    const ctx = makeCtx({
      payload: fixture('json/kev.json'),
      options: {
        itemsPath: 'vulnerabilities',
        fields: { value: 'cveID', context: 'vulnerabilityName', firstSeen: 'dateAdded' },
      },
    })
    const records = (await json.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['CVE-2026-140097', 'CVE-2025-0001'])
    expect(records[0]!.type).toBe('cve')
    expect(records[0]!.firstSeen).toBe('2026-12-11T00:00:00.000Z')
  })

  it('fails on malformed JSON and tolerates empty arrays', async () => {
    await expect(json.parse(makeCtx({ payload: fixture('json/bad.json') }))).rejects.toBeInstanceOf(ParseError)
    const empty = (await json.parse(makeCtx({ payload: fixture('json/empty.json') }))) as Record0[]
    expect(empty).toEqual([])
  })

  it('exposes path tokenization and item resolution', () => {
    expect(json.tokenizeItemsPath('data.items[*].ioc')).toEqual(['data', 'items', '*', 'ioc'])
    expect(json.tokenizeItemsPath('$')).toEqual([])
    const { items } = json.resolveItems({ data: { items: [{ a: 1 }, { a: 2 }] } }, 'data.items[*]')
    expect(items).toEqual([{ a: 1 }, { a: 2 }])
    expect(json.resolveItems([1, 2, 3]).items).toEqual([1, 2, 3])
    expect(json.resolveItems({ items: [{ x: 1 }] }).items).toEqual([{ x: 1 }])
  })
})

describe('rss/atom/rdf parsers', () => {
  it('parses RSS 2.0 with CDATA descriptions and defanged IOCs', async () => {
    const ctx = makeCtx({ payload: fixture('xml/rss2.xml'), source: { tags: ['research'] } })
    const records = (await rss.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['http://evil.test-domain.top/gate', '45.155.205.233', 'bad-login.test-domain.top']))
    expect(records.some((record) => record.cves?.includes('CVE-2024-3400'))).toBe(true)
    expect(records.some((record) => record.family === 'LockBit')).toBe(true)
    expect(records[0]!.feedUrl).toBe('https://example.org/posts/1')
  })

  it('parses Atom 1.0 entries and only fetches articles when enabled', async () => {
    const ctx = makeCtx({ payload: fixture('xml/atom.xml') })
    const records = (await atom.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['91.240.118.172', 'evil-atom.test-domain.top']))
    expect(ctx.requested).toEqual([])
  })

  it('parses RSS 1.0 / RDF feeds with dc:date', async () => {
    const ctx = makeCtx({ payload: fixture('xml/rdf.xml') })
    const records = (await rss.parse(ctx)) as Record0[]
    expect(values(records)).toContain('bad-jp.test-domain.top')
    expect(values(records)).toContain('8.8.4.4')
    expect(byType(records, 'ipv4')).toHaveLength(1) // 203.0.114.9 is documentation space
    expect(records[0]!.firstSeen).toBe('2026-03-03T00:00:00.000Z')
  })

  it('fetches linked articles when fetchArticles is enabled', async () => {
    const ctx = makeCtx({
      payload: fixture('xml/rss2.xml'),
      options: { fetchArticles: true, maxArticles: 2, articleContentSelector: 'article' },
      responses: {
        '/posts/1': { text: fixture('html/article.html'), finalUrl: 'https://example.org/posts/1' },
        '/posts/2': { text: '<html><body><article>No IOCs here, just words that are long enough to pass.</article></body></html>', finalUrl: 'https://example.org/posts/2' },
      },
    })
    const records = (await rss.parse(ctx)) as Record0[]
    expect(ctx.requested).toContain('https://example.org/posts/1')
    expect(values(records)).toEqual(expect.arrayContaining(['91.240.118.172', 'https://drop.test-domain.top/a']))
    expect(records.some((record) => record.feedUrl === 'https://example.org/posts/1')).toBe(true)
  })

  it('supports includeLinkAsIoc for link-based feeds', async () => {
    const payload = fixture('xml/rss2.xml').replace(/https:\/\/example\.org\/posts\/1/g, 'https://evil.test-domain.top/post/1')
    const ctx = makeCtx({ payload, options: { includeLinkAsIoc: true } })
    const records = (await rss.parse(ctx)) as Record0[]
    expect(values(records)).toContain('https://evil.test-domain.top/post/1')
  })

  it('tolerates malformed XML without crashing the run', async () => {
    const records = (await rss.parse(makeCtx({ payload: fixture('xml/bad.xml') }))) as Record0[]
    expect(records).toEqual([])
  })

  it('exposes item link resolution for tests', () => {
    expect(rss.extractItemLink({ link: '/relative' }, 'https://example.org/feed')).toBe('https://example.org/relative')
    expect(rss.extractItemLink({ link: [{ '@_href': 'https://example.org/x', '@_rel': 'alternate' }] }, 'https://example.org')).toBe(
      'https://example.org/x',
    )
  })
})

describe('stix parser', () => {
  it('extracts indicators from patterns', async () => {
    const ctx = makeCtx({ payload: fixture('stix/tweetfeed.json') })
    const records = (await stix.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(
      expect.arrayContaining([
        'antiaginbsgbank.com',
        'fa374b64a6b99e2c4addf32811e54d4e3eacf5e51c9d7661dbc2e0537185fbf6',
        '45.155.205.233',
        'http://evil.test-domain.top/gate',
      ]),
    )
    expect(byType(records, 'sha256')).toHaveLength(1)
    expect(records[0]!.firstSeen).toBe('2026-12-12T01:07:36.000Z')
  })

  it('extracts observables from observed-data and bare objects', async () => {
    const ctx = makeCtx({ payload: fixture('stix/observables.json') })
    const records = (await stix.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(
      expect.arrayContaining(['45.155.205.233', 'observable.test-domain.top', 'https://obs.test-domain.top/a']),
    )
    expect(records.every((record) => record.firstSeen === '2026-01-01T00:00:00.000Z' || record.firstSeen === undefined)).toBe(true)
  })

  it('parses patterns with AND comparisons and flags type hints', () => {
    const comparisons = stix.parseStixPattern("[ipv4-addr:value = '1.2.3.4'] AND [url:value = 'http://x.test-domain.top']")
    expect(comparisons).toEqual([
      { objectType: 'ipv4-addr', property: 'value', value: '1.2.3.4' },
      { objectType: 'url', property: 'value', value: 'http://x.test-domain.top' },
    ])
  })

  it('fails on bundles without objects', async () => {
    await expect(stix.parse(makeCtx({ payload: '{"type":"bundle","objects":[]}' }))).rejects.toBeInstanceOf(ParseError)
  })
})

describe('misp parser', () => {
  it('maps MISP attributes incl. composite types', async () => {
    const ctx = makeCtx({ payload: fixture('misp/event.json') })
    const records = (await misp.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(
      expect.arrayContaining([
        'misp-domain.test-domain.top',
        '45.155.205.233',
        'http://misp-domain.test-domain.top/login',
        'fa374b64a6b99e2c4addf32811e54d4e3eacf5e51c9d7661dbc2e0537185fbf6',
        'combo.test-domain.top',
        '91.240.118.172',
        '8.8.4.4',
      ]),
    )
    expect(values(records)).not.toContain('not@an-ioc.test-domain.top')
    expect(records[0]!.context).toMatch(/Phishing campaign/)
    expect(records[0]!.tags).toEqual(expect.arrayContaining(['phishing', 'tlp:white']))
    expect(records.find((record) => record.value === 'misp-domain.test-domain.top')!.firstSeen).toBe('2026-01-01T00:00:00.000Z')
  })

  it('auto-detects MISP feed manifests and fetches recent events', async () => {
    const ctx = makeCtx({
      payload: fixture('misp/feed-manifest.json'),
      responses: {
        'aaaaaaaa-1111': { text: fixture('misp/event-aaaaaaaa-1111-2222-3333-444444444444.json'), finalUrl: 'https://example.org/aaaaaaaa-1111.json' },
        'bbbbbbbb-1111': { text: fixture('misp/event-bbbbbbbb-1111-2222-3333-444444444444.json'), finalUrl: 'https://example.org/bbbbbbbb-1111.json' },
      },
    })
    const records = (await misp.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['feed-event.test-domain.top', '91.240.118.172']))
    expect(ctx.requested.length).toBe(2)
  })

  it('exposes manifest and attribute helpers', () => {
    const manifest = misp.detectManifest({ 'aaaa-bbbb': { info: 'event', timestamp: '123' } })
    expect(manifest).toEqual([{ uuid: 'aaaa-bbbb', info: 'event', timestamp: '123' }])
    expect(misp.detectManifest({ Event: { info: 'x' } })).toBeNull()
    expect(misp.attributeValues({ type: 'domain|ip', value: 'a.test-domain.top|1.2.3.4' })).toEqual([
      { value: 'a.test-domain.top', typeHint: 'domain' },
      { value: '1.2.3.4', typeHint: 'ipv4' },
    ])
    expect(misp.attributeValues({ type: 'email', value: 'x@y.z' })).toEqual([])
  })
})

describe('html-list parser', () => {
  it('extracts IOCs from list item titles and dates', async () => {
    const ctx = makeCtx({
      payload: fixture('html/list.html'),
      options: { itemSelector: '.item', linkSelector: 'a[href]', titleSelector: 'a', dateSelector: 'time' },
    })
    const records = (await htmlList.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['evil-list.test-domain.top', 'CVE-2024-3400']))
    const domainRecord = records.find((record) => record.value === 'evil-list.test-domain.top')!
    expect(domainRecord.firstSeen).toBe('2026-05-01T00:00:00.000Z')
    expect(domainRecord.feedUrl).toBe('https://example.org/advisories/1')
    expect(ctx.requested).toEqual([])
  })

  it('fetches article pages when enabled, with per-link titles', async () => {
    const ctx = makeCtx({
      payload: fixture('html/list.html'),
      options: { itemSelector: '.item', fetchArticles: true, maxArticles: 2, articleContentSelector: 'article' },
      responses: {
        '/advisories/1': { text: fixture('html/article.html'), finalUrl: 'https://example.org/advisories/1' },
        '/advisories/2': { text: '<html><body><article>Not enough interesting content here today.</article></body></html>', finalUrl: 'https://example.org/advisories/2' },
      },
    })
    const records = (await htmlList.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['91.240.118.172']))
    expect(ctx.requested.length).toBe(2)
  })

  it('handles Chinese UTF-8 listing pages', async () => {
    const ctx = makeCtx({
      payload: fixture('html/chinese-list.html'),
      options: { itemSelector: '.item', titleSelector: 'a', dateSelector: '.time' },
    })
    const records = (await htmlList.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['evil-cn.test-domain.top', 'CVE-2026-12345']))
  })

  it('fails when the item selector matches nothing', async () => {
    await expect(
      htmlList.parse(makeCtx({ payload: fixture('html/list.html'), options: { itemSelector: '.does-not-exist' } })),
    ).rejects.toBeInstanceOf(ParseError)
  })

  it('exposes list item parsing', () => {
    const items = htmlList.parseListItems(fixture('html/list.html'), 'https://example.org/list', {
      itemSelector: '.item',
      dateSelector: 'time',
    })
    expect(items).toHaveLength(3)
    expect(items[0]).toMatchObject({ title: expect.stringContaining('evil-list.test-domain.top'), date: '2026-05-01' })
  })
})

describe('html-article parser', () => {
  it('fetches fixed article URLs and extracts IOCs with context', async () => {
    const ctx = makeCtx({
      options: { urls: ['https://example.org/a/1'], articleContentSelector: 'article' },
      responses: {
        'https://example.org/a/1': { text: fixture('html/article.html'), finalUrl: 'https://example.org/a/1' },
      },
    })
    const records = (await htmlArticle.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['91.240.118.172', 'https://drop.test-domain.top/a', 'CVE-2024-3400']))
    expect(records[0]!.context).toMatch(/LockBit/)
    expect(records.every((record) => record.feedUrl === 'https://example.org/a/1')).toBe(true)
  })

  it('fails when every article URL fails', async () => {
    const ctx = makeCtx({
      options: { urls: ['https://example.org/a/1'] },
      responses: { 'https://example.org/a/1': () => Promise.reject(new Error('boom')) },
    })
    await expect(htmlArticle.parse(ctx)).rejects.toBeInstanceOf(ParseError)
  })
})

describe('wechat-rss parser', () => {
  it('parses a bridge feed and fetches article bodies by default', async () => {
    const ctx = makeCtx({
      payload: fixture('xml/rss2.xml'),
      options: { maxArticles: 1, articleContentSelector: '.rich_media_content' },
      responses: {
        '/posts/1': { text: fixture('html/article.html'), finalUrl: 'https://example.org/posts/1' },
      },
    })
    const records = (await wechatRss.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(expect.arrayContaining(['91.240.118.172']))
    expect(ctx.requested).toEqual(['https://example.org/posts/1'])
  })
})

describe('api parser', () => {
  it('fetches a single JSON page', async () => {
    const ctx = makeCtx({
      payload: undefined,
      url: 'https://api.example.org/v1/iocs',
      options: { itemsPath: 'data[*]', fields: { value: 'ioc', category: 'threat_type' } },
      responses: {
        'https://api.example.org/v1/iocs': {
          text: JSON.stringify({ data: [{ ioc: '1.2.3.4', threat_type: 'botnet_cc' }, { ioc: 'evil.test-domain.top', threat_type: 'phishing' }] }),
          finalUrl: 'https://api.example.org/v1/iocs',
        },
      },
    })
    const records = (await api.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['1.2.3.4', 'evil.test-domain.top'])
    expect(records[0]!.categories).toEqual(expect.arrayContaining(['c2']))
  })

  it('paginates with ?page= parameters and stops on empty pages', async () => {
    const ctx = makeCtx({
      url: 'https://api.example.org/v1/iocs',
      options: {
        itemsPath: 'items[*]',
        fields: { value: 'ioc' },
        pagination: { type: 'page', param: 'page', start: 1, maxPages: 5, pageSizeParam: 'limit', pageSize: 2 },
      },
      responses: {
        'page=1': { text: JSON.stringify({ items: [{ ioc: '1.2.3.4' }, { ioc: '5.6.7.8' }] }), finalUrl: 'https://api.example.org/v1/iocs?page=1&limit=2' },
        'page=2': { text: JSON.stringify({ items: [{ ioc: '9.9.9.9' }] }), finalUrl: 'https://api.example.org/v1/iocs?page=2&limit=2' },
        'page=3': { text: JSON.stringify({ items: [] }), finalUrl: 'https://api.example.org/v1/iocs?page=3&limit=2' },
      },
    })
    const records = (await api.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['1.2.3.4', '5.6.7.8', '9.9.9.9'])
    expect(ctx.requested[0]).toContain('page=1')
    expect(ctx.requested[0]).toContain('limit=2')
  })

  it('follows link pagination from the response body', async () => {
    const ctx = makeCtx({
      url: 'https://api.example.org/v1/iocs',
      options: {
        itemsPath: 'items[*]',
        fields: { value: 'ioc' },
        pagination: { type: 'link', nextPath: 'next', maxPages: 3 },
      },
      responses: {
        'https://api.example.org/v1/iocs': {
          text: JSON.stringify({ items: [{ ioc: '1.2.3.4' }], next: 'https://api.example.org/v1/iocs?cursor=abc' }),
        },
        'cursor=abc': { text: JSON.stringify({ items: [{ ioc: '5.6.7.8' }] }) },
      },
    })
    const records = (await api.parse(ctx)) as Record0[]
    expect(values(records)).toEqual(['1.2.3.4', '5.6.7.8'])
    expect(ctx.requested).toHaveLength(2)
  })

  it('throws when the first page fails but degrades on later page failures', async () => {
    const failingFirst = makeCtx({
      url: 'https://api.example.org/v1/iocs',
      options: { itemsPath: 'items[*]', fields: { value: 'ioc' }, pagination: { type: 'page', maxPages: 2 } },
      responses: { 'https://api.example.org/v1/iocs': () => Promise.reject(new Error('boom')) },
    })
    await expect(api.parse(failingFirst)).rejects.toThrow(/boom/)

    const laterFailure = makeCtx({
      url: 'https://api.example.org/v1/iocs',
      options: { itemsPath: 'items[*]', fields: { value: 'ioc' }, pagination: { type: 'page', maxPages: 2 } },
      responses: {
        'page=1': { text: JSON.stringify({ items: [{ ioc: '1.2.3.4' }] }) },
        'page=2': () => Promise.reject(new Error('second page down')),
      },
    })
    const records = (await api.parse(laterFailure)) as Record0[]
    expect(values(records)).toEqual(['1.2.3.4'])
    expect(laterFailure.warnings.some((warning: any) => warning.event === 'api.page_failed')).toBe(true)
  })
})

describe('GBK / Chinese payload decoding integration', () => {
  it('decodes a GBK HTML page through the HTTP layer before parsing', async () => {
    const { createHttpClient } = await import('../../scripts/lib/http.mjs')
    const gbk = fixtureBuffer('html/gbk.html')
    const client = createHttpClient({
      useCache: false,
      retries: 0,
      rateLimitMs: 0,
      logger: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
      fetchImpl: async () =>
        new Response(gbk as any, { status: 200, headers: { 'content-type': 'text/html; charset=gb2312' } }),
    })
    const page = await client.fetchUrl('https://example.org/gbk')
    expect(page.text).toContain('中国网络安全')
    const records = (await htmlList.parse(
      makeCtx({ payload: page.text, options: { itemSelector: 'p' } }),
    )) as Record0[]
    expect(values(records)).toContain('bad-gbk.test-domain.top')
  })
})
