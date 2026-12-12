<div align="center">

<img src="public/brand/og.png" alt="Pig IOC" width="720" />

# Pig IOC

**Free IP and domain threat intelligence — collected, verified and served as an open static API.**

[![License: MIT](https://img.shields.io/badge/license-MIT-14171a.svg)](LICENSE)
[![Sources](https://img.shields.io/badge/public%20sources-78-e58a9e.svg)](docs/SOURCES.md)
[![API](https://img.shields.io/badge/api-static%20JSON-14171a.svg)](docs/API.md)
[![UI](https://img.shields.io/badge/interface-dark%20%2F%20light-e58a9e.svg)](docs/ARCHITECTURE.md)

Pig IOC continuously collects public threat-intelligence feeds, CERT/national
security notices, enterprise security advisories and community research;
normalizes, validates, deduplicates, classifies and scores every indicator;
enriches IP addresses with geolocation and ASN data; and publishes the result
as a static, cache-friendly JSON service with full dataset exports.

</div>

---

## Highlights

- **78 public source configurations + a curated historical overlay.** Open IOC feeds, CERT and government notices (including Chinese national platforms), enterprise vendor advisories, community blocklists, research feeds and configurable WeChat public-account RSS bridges. The published dataset currently carries **~220,000 IP/domain/hash/CVE indicators**, including CC-BY-SA-licensed and curated historical indicators with explicit provenance and licence obligations.
- **Clean intelligence, not raw noise.** Strict canonicalization and validation (IP/CIDR/domain/URL/hash/CVE), cross-source deduplication, threat classification, confidence and quality scoring, benign/allowlist filtering, expiry handling.
- **Geo and network enrichment.** Every IP is mapped to country, region, city and coordinates via the free DB-IP Lite database, with ASN organization details; the UI plots everything on an offline world map.
- **Intelligence as a service.** A serverless static API with hash-bucketed exact lookup, browsable feeds, dataset metadata, JSON Schema and OpenAPI; full exports in JSONL, CSV, STIX 2.1 and MISP; a local `npm run serve` mode exposes the same API plus a server-side lookup endpoint.
- **Provenance first.** Every indicator carries its source ids, timestamps, licence identifiers and source links, and each published source lists its required attribution in the catalogue and dataset metadata. Only sources that permit republication are published. Full catalogue with licenses and terms in [docs/SOURCES.md](docs/SOURCES.md).
- **Fast offline-first UI.** Dashboard with world map, universal lookup, filterable feed, source health and API documentation. Dark/light themes, English and Simplified Chinese, no external CDN calls.
- **Scheduled by GitHub Actions.** Crawl → enrich → build → verify → release pipeline runs on a schedule; regressions and degraded crawls cannot overwrite a good dataset.

## Screenshots

| Dashboard | Lookup |
| --- | --- |
| [![Dashboard](docs/screenshots/dashboard-light.webp)](docs/screenshots/dashboard-light.webp) | [![Indicator lookup](docs/screenshots/lookup-ip.webp)](docs/screenshots/lookup-ip.webp) |
| **Feed** | **Sources & licences** |
| [![Feed](docs/screenshots/feed.webp)](docs/screenshots/feed.webp) | [![Sources](docs/screenshots/sources.webp)](docs/screenshots/sources.webp) |
| **Dark theme** | **Simplified Chinese** |
| [![Dark theme](docs/screenshots/dashboard-dark.webp)](docs/screenshots/dashboard-dark.webp) | [![Chinese UI](docs/screenshots/dashboard-zh.webp)](docs/screenshots/dashboard-zh.webp) |

<p align="center"><img src="docs/screenshots/api.webp" alt="Static API documentation" width="720" /></p>

## Quick start

Requires Node.js 22.12 or newer.

```bash
npm ci
npm run dev            # http://127.0.0.1:5174/
```

The repository ships a small seed dataset (`public/data/v1/`), so the UI works
offline out of the box. Rebuild data locally:

```bash
npm run data:seed      # regenerate the committed seed (after changing the pipeline)
npm run serve          # local static API + lookup endpoint: http://127.0.0.1:8787/
```

Full collection pipeline:

```bash
npm run sources:validate
npm run crawl -- --max-records 500      # writes .crawl-output/ (gitignored)
npm run geo:update                      # DB-IP Lite city + ASN (CC BY 4.0)
npm run data:build -- --require-geo     # writes public/data/v1/ + exports
npm run data:verify
```

Production build:

```bash
npm run build          # dist/, base path /pigioc/
npm run preview
```

## Data sources

Sources are declared as validated YAML files under `sources/` and grouped by
category: `open-ioc`, `cert`, `government`, `vendor`, `community`, `wechat` and
`research`. Each entry records the feed format, license, redistribution policy
and required attribution. See [docs/SOURCES.md](docs/SOURCES.md) for the full
catalog, terms and how to add a source.

Only sources whose licenses allow republication contribute to the published
service. Feeds with restrictive terms can still be processed for local use when
configured, but their indicators are excluded from public output.

## Intelligence API

The service is a static JSON API — no accounts, no API keys, no tracking.

```
data/v1/meta.json                        dataset metadata, source catalog, bucket counts, attribution
data/v1/lookup/<type>/<bucket>.json      exact-match lookup shard (ipv4, ipv6, domain, url, hashes, cve, cidr)
data/v1/feeds/<type>/<page>.json         browsable indicators
data/v1/geo/countries.json               world-map aggregates
data/v1/sources.json                     source catalogue and health
data/v1/schema.json                      JSON Schema for one indicator
data/v1/openapi.yaml                     OpenAPI 3.1 description
```

Lookup is a single `fnv1a32(normalized) % buckets` bucket fetch; see
[docs/API.md](docs/API.md) and ready-made client snippets in
[docs/EXAMPLES.md](docs/EXAMPLES.md).

Full exports are published with every dataset release:
`all.jsonl.gz`, `ip.jsonl.gz`, `domain.jsonl.gz`, `all.csv.gz`,
`stix-bundle.json.gz` (STIX 2.1) and `misp-event.json.gz` (MISP 2.4).

## How it works

```
sources/*.yaml ─► crawler (GitHub Actions) ─► raw observations
        │                                        │
        │                               normalize · validate · dedupe
        │                               classify · score · geo enrich
        │                                        │
        └──────────────────────────────► static dataset build
                                                 │
                     meta · lookup shards · feeds · geo stats · schemas
                                                 │
                              GitHub Release assets  ─►  GitHub Pages
                                                 │
                                   UI / static API / exports
```

Architecture, data model, quality methodology and deployment:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/DATA-MODEL.md](docs/DATA-MODEL.md),
[docs/METHODOLOGY.md](docs/METHODOLOGY.md),
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Privacy

Pig IOC is a static site and static API. There is no backend at request time,
no analytics and no user accounts. The UI reads JSON files from its own origin;
lookups happen in your browser. Feed collection runs in GitHub Actions with no
end-user data involved.

## Licensing

Code: [MIT](LICENSE). Threat data remains under the licenses of its sources and
is redistributed only where permitted; every indicator and source carries
license/attribution metadata. IP geolocation includes data from
[DB-IP](https://db-ip.com) under CC BY 4.0. The world map uses public-domain
Natural Earth data. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[docs/SOURCES.md](docs/SOURCES.md).
