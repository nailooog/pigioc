import { useEffect } from 'react'
import type { ReactNode } from 'react'
import { useI18n } from '@/i18n'
import { useMetaStore } from '@/state/meta'
import { dataBaseUrl, dataUrl, SERVICE_LINKS } from '@/utils/api'
import { formatBytes } from '@/utils/format'
import { safeHref } from '@/utils/safe-url'
import {
  CodeBlock,
  CopyButton,
  LoadingPanel,
} from '@/components/ui/primitives'
import {
  ArrowRightIcon,
  CodeIcon,
  DatabaseIcon,
  DownloadIcon,
  ExternalIcon,
  LockIcon,
  TerminalIcon,
} from '@/components/ui/icons'

interface EndpointRow {
  path: string
  description: string
  example?: { label: string; href: string }
}

function relativeToSite(value: string): string | undefined {
  if (/^https:\/\//.test(value)) return value
  if (/^http:\/\//.test(value)) return undefined
  try {
    return new URL(value, window.location.href).href
  } catch {
    return undefined
  }
}

export function ApiPage() {
  const { t, locale, formatDate, formatNumber: formatLocaleNumber } = useI18n()
  const meta = useMetaStore((state) => state.meta)
  const status = useMetaStore((state) => state.status)
  const base = dataBaseUrl()

  useEffect(() => {
    void useMetaStore.getState().load()
  }, [])

  const endpoints: EndpointRow[] = [
    {
      path: 'meta.json',
      description: t('api.endpoints.meta'),
      example: { label: 'meta.json', href: SERVICE_LINKS.meta() },
    },
    {
      path: 'lookup/<type>/<bucket>.json',
      description: t('api.endpoints.lookup'),
      example: { label: 'lookup/ipv4/0.json', href: SERVICE_LINKS.lookup('ipv4', 0) },
    },
    {
      path: 'feeds/<type>/index.json',
      description: t('api.endpoints.feedIndex'),
      example: { label: 'feeds/ipv4/index.json', href: SERVICE_LINKS.feedIndex('ipv4') },
    },
    {
      path: 'feeds/<type>/<page>.json',
      description: t('api.endpoints.feedPage'),
      example: { label: 'feeds/ipv4/0.json', href: SERVICE_LINKS.feedPage('ipv4', 0) },
    },
    {
      path: 'geo/countries.json',
      description: t('api.endpoints.geo'),
      example: { label: 'geo/countries.json', href: SERVICE_LINKS.geo() },
    },
    {
      path: 'sources.json',
      description: t('api.endpoints.sources'),
      example: { label: 'sources.json', href: SERVICE_LINKS.sources() },
    },
    {
      path: 'schema.json',
      description: t('api.endpoints.schema'),
      example: { label: 'schema.json', href: SERVICE_LINKS.schema() },
    },
    {
      path: 'openapi.yaml',
      description: t('api.endpoints.openapi'),
      example: { label: 'openapi.yaml', href: SERVICE_LINKS.openapi() },
    },
  ]

  const jsExample = `const BASE = '${base}'

function fnv1a32(value) {
  let hash = 0x811c9dc5
  for (const byte of new TextEncoder().encode(value)) {
    hash ^= byte
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

const meta = await fetch(BASE + 'meta.json').then((r) => r.json())
const value = '1.2.3.4'                       // canonical form
const bucket = fnv1a32(value) % meta.buckets.ipv4
const shard = await fetch(BASE + 'lookup/ipv4/' + bucket + '.json').then((r) => r.json())
const indicator = shard.items[value] ?? null`

  const quickExample = `const meta = await fetch('${base}meta.json').then((r) => r.json())
const index = await fetch('${base}feeds/domain/index.json').then((r) => r.json())
console.log(meta.counts, index.total)`

  const curlExample = `BASE="${base.replace(/\/$/, '')}"

# dataset metadata
curl -s "$BASE/meta.json" | jq '{generatedAt, counts}'

# one lookup shard (bucket = fnv1a32(value) % meta.buckets[type])
curl -s "$BASE/lookup/ipv4/<bucket>.json" | jq '.items["1.2.3.4"]'

# feed index and a page
curl -s "$BASE/feeds/domain/index.json" | jq
curl -s "$BASE/feeds/domain/0.json" | jq '.items[:3]'`

  const localExample = `npm run data:build   # generate public/data/v1 from the local crawl
npm run serve        # http://127.0.0.1:8787 with CORS

curl -s "http://127.0.0.1:8787/api/v1/query?value=1.2.3.4" | jq`

  const downloads = (() => {
    if (meta?.dumps !== undefined && meta.dumps.length > 0) {
      return meta.dumps.map((dump) => {
        const href = dump.url.startsWith('http') ? safeHref(dump.url) : relativeToSite(dump.url)
        return {
          key: `${dump.type}-${dump.format}`,
          format: dump.format,
          title: dump.title,
          meta: [
            dump.bytes !== undefined ? formatBytes(dump.bytes, locale) : null,
            dump.sha256 !== undefined ? `sha256 ${dump.sha256.slice(0, 12)}` : null,
          ].filter((value): value is string => value !== null),
          href,
        }
      })
    }
    return [
      { key: 'all-jsonl', format: 'JSONL', title: 'all.jsonl.gz', meta: [], href: undefined },
      { key: 'ip-jsonl', format: 'JSONL', title: 'ip.jsonl.gz', meta: [], href: undefined },
      { key: 'domain-jsonl', format: 'JSONL', title: 'domain.jsonl.gz', meta: [], href: undefined },
      { key: 'all-csv', format: 'CSV', title: 'all.csv.gz', meta: [], href: undefined },
      { key: 'stix', format: 'STIX 2.1', title: 'stix-bundle.json.gz', meta: [], href: undefined },
      { key: 'misp', format: 'MISP', title: 'misp-event.json.gz', meta: [], href: undefined },
    ]
  })()

  const termsAttribution: ReactNode =
    meta !== null ? (
      <ul>
        {meta.attribution.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    ) : null

  return (
    <div className="page container">
      <header className="page-head">
        <div className="page-head__main">
          <span className="eyebrow">
            <span className="eyebrow__dot" />
            {t('api.eyebrow')}
          </span>
          <h1 className="page-title">{t('api.title')}</h1>
          <p className="page-lede">{t('api.lede')}</p>
        </div>
        <div className="row">
          <a className="btn btn--secondary btn--sm" href={SERVICE_LINKS.openapi()} target="_blank" rel="noreferrer">
            OpenAPI <ExternalIcon size={12} />
          </a>
          <a className="btn btn--ghost btn--sm" href={SERVICE_LINKS.schema()} target="_blank" rel="noreferrer">
            JSON Schema <ExternalIcon size={12} />
          </a>
        </div>
      </header>

      <div className="api-hero">
        <div className="stack">
          <div className="api-base">
            <span className="api-base__label">{t('api.baseUrl')}</span>
            <span className="api-base__value" title={base}>
              {base}
            </span>
            <CopyButton value={base} />
          </div>
          <div className="api-facts">
            <span className="chip">
              <LockIcon size={11} /> {t('api.facts.auth')}
            </span>
            <span className="chip">
              <DatabaseIcon size={11} /> {t('api.facts.static')}
            </span>
            <span className="chip">
              <CodeIcon size={11} /> {t('api.facts.json')}
            </span>
            <span className="chip">
              <ExternalIcon size={11} /> {t('api.facts.cors')}
            </span>
          </div>
          <p className="hint">{t('api.baseHint')}</p>
          {meta !== null ? (
            <div className="hint">
              {t('api.datasetLine', {
                count: formatLocaleNumber(meta.counts.indicators),
                date: formatDate(meta.generatedAt),
                build: meta.buildId,
              })}
            </div>
          ) : null}
          <div className="row" style={{ flexWrap: 'wrap' }}>
            <a className="btn btn--primary btn--sm" href="#/feed">
              {t('api.exploreData')} <ArrowRightIcon size={12} />
            </a>
            <a className="btn btn--ghost btn--sm" href="#/sources">
              {t('api.sourceCatalogue')}
            </a>
          </div>
        </div>
        <div>
          <CodeBlock code={quickExample} label={t('api.quickStart')} language="js" />
        </div>
      </div>

      <section className="section">
        <div className="section-head">
          <div className="section-head__title">
            <h2 className="section-title">{t('api.endpointsTitle')}</h2>
            <span className="section-sub">{t('api.endpointsSub')}</span>
          </div>
        </div>
        <div className="endpoint-list" data-testid="api-endpoints">
          {endpoints.map((endpoint) => (
            <div className="endpoint-row" key={endpoint.path}>
              <span className="endpoint-method">GET</span>
              <span className="endpoint-path">{endpoint.path}</span>
              <span className="endpoint-desc">{endpoint.description}</span>
              <span className="endpoint-actions">
                {endpoint.example !== undefined ? (
                  <a
                    className="icon-btn icon-btn--sm"
                    href={endpoint.example.href}
                    target="_blank"
                    rel="noreferrer"
                    title={endpoint.example.label}
                    aria-label={endpoint.example.label}
                  >
                    <ExternalIcon size={13} />
                  </a>
                ) : null}
                <CopyButton value={endpoint.example?.href ?? dataUrl(endpoint.path)} size={13} />
              </span>
            </div>
          ))}
        </div>
      </section>

      <section className="section">
        <div className="section-head">
          <div className="section-head__title">
            <h2 className="section-title">{t('api.algorithmTitle')}</h2>
            <span className="section-sub">{t('api.algorithmSub')}</span>
          </div>
        </div>
        <div className="api-grid">
          <div className="card">
            <div className="card__body">
              <ol className="step-list">
                <li className="step">
                  <span className="step__num">1</span>
                  <span>{t('api.step.normalize')}</span>
                </li>
                <li className="step">
                  <span className="step__num">2</span>
                  <span>{t('api.step.type')}</span>
                </li>
                <li className="step">
                  <span className="step__num">3</span>
                  <span>{t('api.step.bucket')}</span>
                </li>
                <li className="step">
                  <span className="step__num">4</span>
                  <span>{t('api.step.fetch')}</span>
                </li>
              </ol>
              <div className="callout callout--accent" style={{ marginTop: 16 }}>
                <CodeIcon size={15} className="callout__icon" />
                <span>{t('api.algorithmNote')}</span>
              </div>
            </div>
          </div>
          <div>
            <CodeBlock code={jsExample} label={t('api.jsExample')} language="js" />
          </div>
        </div>
      </section>

      <section className="section">
        <div className="api-grid">
          <div>
            <div className="section-head">
              <h2 className="section-title">{t('api.curlTitle')}</h2>
            </div>
            <CodeBlock code={curlExample} label={t('api.curlExample')} language="bash" />
          </div>
          <div>
            <div className="section-head">
              <div className="section-head__title">
                <h2 className="section-title">{t('api.localTitle')}</h2>
                <span className="section-sub">{t('api.localSub')}</span>
              </div>
            </div>
            <div className="card">
              <div className="card__body">
                <div className="row" style={{ marginBottom: 10 }}>
                  <span style={{ color: 'var(--intel-strong)' }}>
                    <TerminalIcon size={14} />
                  </span>
                  <span className="hint">{t('api.localText')}</span>
                </div>
                <CodeBlock code={localExample} label={t('api.localCommand')} language="bash" />
                <div className="callout" style={{ marginTop: 12 }}>
                  <DatabaseIcon size={15} className="callout__icon" />
                  <span>{t('api.localNote')}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="section">
        <div className="section-head">
          <div className="section-head__title">
            <h2 className="section-title">{t('api.downloadsTitle')}</h2>
            <span className="section-sub">
              {meta?.dumps !== undefined && meta.dumps.length > 0
                ? t('api.downloadsSub')
                : t('api.releaseNote')}
            </span>
          </div>
          {meta?.dumps !== undefined && meta.dumps.length > 0 ? (
            <span className="card__meta">{t('api.releaseAssets')}</span>
          ) : null}
        </div>
        <div className="downloads">
          {downloads.map((download) => {
            const content = (
              <>
                <span className="download-card__format">{download.format}</span>
                <span className="download-card__title">{download.title}</span>
                {download.meta.length > 0 ? (
                  <span className="download-card__meta">
                    {download.meta.map((entry) => (
                      <span key={entry}>{entry}</span>
                    ))}
                  </span>
                ) : (
                  <span className="download-card__meta">{t('api.releaseAsset')}</span>
                )}
              </>
            )
            return download.href !== undefined ? (
              <a key={download.key} className="download-card" href={download.href} target="_blank" rel="noreferrer">
                {content}
                <span className="download-card__meta">
                  <DownloadIcon size={11} /> {t('api.download')}
                </span>
              </a>
            ) : (
              <div key={download.key} className="download-card">
                {content}
                <span className="download-card__meta">{t('api.bundledWithRelease')}</span>
              </div>
            )
          })}
        </div>
      </section>

      <section className="section">
        <div className="section-head">
          <div className="section-head__title">
            <h2 className="section-title">{t('api.linksTitle')}</h2>
            <span className="section-sub">{t('api.linksSub')}</span>
          </div>
        </div>
        <div className="card">
          <div className="card__body">
            <div className="api-links">
              {[
                { key: 'openapi', label: 'OpenAPI 3.1', path: 'openapi.yaml', href: SERVICE_LINKS.openapi() },
                { key: 'schema', label: 'JSON Schema', path: 'schema.json', href: SERVICE_LINKS.schema() },
                { key: 'sources', label: t('api.sourceCatalogue'), path: 'sources.json', href: SERVICE_LINKS.sources() },
                { key: 'meta', label: t('api.datasetMeta'), path: 'meta.json', href: SERVICE_LINKS.meta() },
              ].map((link) => (
                <div className="api-link-row" key={link.key}>
                  <div className="api-link-row__main">
                    <span className="api-link-row__label">{link.label}</span>
                    <span className="api-link-row__path">{link.path}</span>
                  </div>
                  <div className="api-link-row__actions">
                    <CopyButton value={link.href} size={13} />
                    <a className="icon-btn icon-btn--sm" href={link.href} target="_blank" rel="noreferrer" aria-label={link.label}>
                      <ExternalIcon size={13} />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="section">
        <div className="section-head">
          <div className="section-head__title">
            <h2 className="section-title">{t('api.termsTitle')}</h2>
            <span className="section-sub">{t('api.termsSub')}</span>
          </div>
        </div>
        {status === 'loading' && meta === null ? (
          <LoadingPanel label={t('common.loading')} />
        ) : (
          <div className="terms">
            <div className="term-card">
              <span className="term-card__title">
                <LockIcon size={14} /> {t('api.licenseTitle')}
              </span>
              {meta !== null ? (
                <>
                  <p>
                    {t('api.license.dataset')}{' '}
                    <a
                      href={meta.license.url}
                      target="_blank"
                      rel="noreferrer"
                      style={{ color: 'var(--intel-strong)' }}
                    >
                      {meta.license.name}
                    </a>
                  </p>
                  <p>{t('api.license.geo', { provider: meta.geo.provider, license: meta.geo.license })}</p>
                  <p>{t('api.license.redistribution')}</p>
                </>
              ) : (
                <div className="skeleton" style={{ height: 80 }} />
              )}
            </div>
            <div className="term-card">
              <span className="term-card__title">
                <DatabaseIcon size={14} /> {t('api.attributionTitle')}
              </span>
              {termsAttribution}
              <p>{t('api.attributionNote')}</p>
            </div>
          </div>
        )}
      </section>

      <div className="hint" style={{ marginTop: 18, display: 'flex', alignItems: 'center', gap: 7 }}>
        <DatabaseIcon size={12} /> {t('api.footerNote')}
      </div>
    </div>
  )
}
