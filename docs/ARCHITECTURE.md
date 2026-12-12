# Architecture

Pig IOC is a scheduled, serverless threat-intelligence pipeline with a static
service surface. Collection and enrichment run in GitHub Actions; the website
and JSON API are static files hosted on GitHub Pages (or any static host /
object storage). There is no request-time backend, no accounts and no tracking.

## System overview

```
              sources/*.yaml + data/curated (78 feeds + curated overlay, licences, redistribution flags)
                              │
                 ┌────────────▼─────────────┐
                 │ crawler (Node, CI)       │
                 │ fetch · cache · parse    │
                 │ IOC extraction · defang  │
                 └────────────┬─────────────┘
                              │ .crawl-output/raw.ndjson + run.json
                 ┌────────────▼─────────────┐        ┌───────────────────┐
                 │ normalize · validate     │        │ DB-IP Lite city+ASN│
                 │ dedupe · classify · score│◄───────│ (CC BY 4.0, cached)│
                 │ geo/ASN enrichment       │        └───────────────────┘
                 └────────────┬─────────────┘
                              │
                 ┌────────────▼─────────────┐
                 │ dataset builder + verify │
                 │ meta · lookup shards     │
                 │ feeds · geo stats        │
                 │ schemas · OpenAPI        │
                 │ JSONL/CSV/STIX/MISP dumps│
                 └────────────┬─────────────┘
                              │ GitHub Release `ioc-data` + Pages artifact
                 ┌────────────▼─────────────┐
                 │ static service + web UI  │
                 └──────────────────────────┘
```

## Components

| Area | Location | Responsibility |
| --- | --- | --- |
| Source catalog | `sources/**/*.yaml` | Declarative feeds: URL, format, category, parser options, licence, redistribution policy, attribution, language, caps |
| Curated overlay | `data/curated/` | Small, cited historical IOC facts merged before build; priority-pinned through the publication cap |
| Crawler | `scripts/crawl/`, `scripts/lib/{http,cache,source-config,extract}.mjs`, `scripts/lib/parsers/` | Fetch with caching/rate limits, parse every supported format, extract and defang IOCs, emit observations |
| Pipeline | `scripts/lib/{canonical,validate,dedupe,classify,score,geo,geo-db}.mjs` | Canonicalize, validate, merge, classify, score, enrich |
| Geo data | `scripts/geo/`, `.geo-cache/` (gitignored) | Download and verify DB-IP Lite city/ASN MMDBs, offline lookups |
| Dataset builder | `scripts/data/build.mjs`, `scripts/data/seed.mjs` | Produce the static API artifacts, seed dataset and full exports |
| Verification | `scripts/data/verify.mjs` | Schema/bucket/count/checksum/licence/size checks; blocks bad releases |
| Local service | `scripts/serve.mjs` | Serve the static dataset over HTTP and an `/api/v1/query` lookup endpoint |
| Web UI | `src/` | Dashboard, lookup, feed, sources, API docs; offline-first static client |
| Automation | `.github/workflows/` | CI, scheduled sync with gating, Pages deployment |

## Stage 1 — crawling

Sources are YAML files validated against `sources/SCHEMA.md`. The crawler
supports structured formats (`json`, `csv`, `txt`, `hosts`, `stix`, `misp`,
`api`) and content formats (`rss`/`atom` feeds, HTML notice lists, article
pages, WeChat RSS bridges). For every request it applies timeouts, bounded
retries, per-host rate limits, conditional GETs (ETag / Last-Modified) and a
bounded response size. Raw payloads are cached under `.crawl-cache/`, never
committed.

The crawler emits `RawObservation` JSON lines and a run summary with per-source
health (`ok`, `degraded`, `failed`, `skipped`). Its only duty is deterministic
extraction; canonicalization and policy live in the pipeline. Unstructured
article sources contribute only extracted IOC facts plus the article URL and a
short title/context — never article bodies.

## Stage 2 — normalization and enrichment

- **Canonicalization** — IPv4/IPv6 canonical form, lowercase punycode domains,
  normalized URLs (http(s) only, host/path/port normalization), hashes, CVEs,
  CIDRs; defanged inputs (`hxxp`, `[.]`, `(.)`) are restored.
- **Validation** — reject private/reserved/bogon IP space, invalid TLDs,
  single-label hosts, malformed URLs/hashes and known noise (file names,
  version strings, benign allowlist domains/resolvers).
- **Deduplication** — merge observations by `(type, canonical value)`; union
  sources, first/last timestamps, categories, tags, families/CVEs and
  co-occurrence relations; count observations.
- **Classification** — map source tags, context keywords and source-specific
  rules to normalized threat categories, severity and family labels.
- **Scoring** — confidence from source reliability, corroborating sources,
  structured vs extracted evidence and recency; quality from validation
  strength, corroboration, specificity, recency and enrichment coverage.
  Indicators expire per type TTL; allowlisted indicators are retained but
  excluded from public output.
- **Geo/ASN enrichment** — DB-IP Lite City and ASN MMDBs (CC BY 4.0) resolve
  country/region/city/coordinates/accuracy and ASN organisation offline. The
  attribution string is published in `meta.json` and rendered by the UI.

Only indicators whose source allows redistribution are published. Sources with
restrictive terms are excluded from public output and reported in the source
catalog.

## Stage 3 — static service artifacts

The builder writes `public/data/v1/`:

```
meta.json
lookup/<type>/<bucket>.json
feeds/<type>/<index.json, 0.json, 1.json, …>
geo/countries.json
sources.json
schema.json
openapi.yaml
checksums.json
```

Lookup is content-addressed by type and a stable FNV-1a hash:

```
bucket = fnv1a32(canonicalValue) % meta.buckets[type]
```

The browser fetches `meta.json` once, then exactly one small shard per query.
Feed pages are fixed-size (default 250) for pagination/virtualization. Bucket
counts adapt to dataset size so that shards stay small. Full exports
(`JSONL/CSV/STIX 2.1/MISP`) are tarred with the dataset and published as a
GitHub Release asset; the Pages deployment downloads that asset before
building, falling back to the committed seed.

## Stage 4 — UI

A Vite + React + TypeScript static app with hash routing:

- `#/` dashboard: totals, world-map geo distribution, top categories/countries/
  sources, recent indicators, source health;
- `#/lookup`: IP/domain/URL/hash/CVE lookup using the sharded algorithm, with
  provenance, geo/ASN cards, related indicators, raw JSON and API links;
- `#/feed`: filterable, virtualized browsing of the published feeds;
- `#/sources`: full catalogue with licences, attribution and crawl health;
- `#/api`: service documentation, client examples, OpenAPI and export links.

The UI makes no third-party requests: the world map is rendered from a bundled
public-domain GeoJSON, fonts are system fonts and all data comes from the same
origin (or `VITE_DATA_BASE` for a local/mirrored API).

## CI/CD

| Workflow | Trigger | Behaviour |
| --- | --- | --- |
| `ci.yml` | push/PR | typecheck, tests, source validation, seed verification, build |
| `sync-intel.yml` | every 6 hours + manual | crawl, source-health gate, curated overlay merge, geo refresh, build (`--include-expired`, capped), verify, regression gate vs previous release, publish `ioc-data` release asset, upload artifact |
| `deploy.yml` | push main, manual, successful sync | download latest `ioc-data` asset (or seed), test, build, deploy Pages |

Gates that must pass before publishing:

- the source-health gate passes (mass failure, empty crawl and redistribution-source loss are blocked; a few flaky endpoints are tolerated);
- record count did not regress beyond a configurable threshold (~20%) versus
  the previous published dataset;
- every artifact passes `data:verify` (schemas, buckets, counts, checksums,
  licences/attribution, size budget);
- no redistribution-restricted source leaked into public data.

Crawler and geo caches live in GitHub Actions cache, not in git. Secrets are
provided through GitHub Actions secrets.

## Security and privacy

- The service has no request-time backend and stores no user data.
- Crawled content is untrusted: no HTML/script execution in the pipeline, no
  article bodies published, all output is validated data.
- The UI renders values as text and allows only `https:` links; no third-party
  runtime requests.
- Secrets never enter the repository or build artifacts; `.gitignore` excludes
  environment files, caches, geo databases and internal planning notes.
- Data lives under upstream licences; only redistribution-permitted sources are
  published, with attribution in every indicator and in `meta.json`. Share-alike
  sources keep their CC-BY-SA terms; the aggregated database is not relicensed as MIT.

## Repository layout

```
sources/        declarative source catalog (YAML by category)
scripts/        crawl, enrich, build, verify, geo, serve
public/data/    committed seed dataset (generated) and brand/map assets
src/            React UI, types, i18n, icons, styles
tests/          vitest suites for crawlers, pipeline, geo and data artifacts
docs/           architecture, data model, methodology, sources, API, deployment
.github/        CI, scheduled sync and Pages deployment
```

## Extension points

- **Add a source** — add a YAML file under `sources/<category>/`; no code needed
  for existing formats.
- **Add a format/parser** — implement a parser module in `scripts/lib/parsers/`
  and register it in the parser map.
- **Tune quality** — adjust source reliability weights, classification rules,
  TTLs and score weights in `scripts/data/` configuration.
- **Add a locale** — add a locale JSON in `src/i18n/locales/`; the i18n runtime is
  lazy-loaded.
- **Scale data** — tune per-source caps, global caps and bucket counts; the
  static shard layout supports hundreds of thousands of indicators.
