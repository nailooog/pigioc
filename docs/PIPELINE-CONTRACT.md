# Pipeline contract (internal)

These are the stable interfaces between the crawler stage, the enrichment/build
stage and the static service artifacts. The TypeScript definitions live in
`src/types/ioc.ts`; the crawler stage is JavaScript, so this document is the
source of truth for the JSONL hand-off.

## Stage 1 — crawl → `.crawl-output/`

### `raw.ndjson`
One JSON object per line (`RawObservation` in `src/types/ioc.ts`):

```json
{
  "sourceId": "abusech-urlhaus",
  "sourceCategory": "open-ioc",
  "sourceUrl": "https://urlhaus.abuse.ch/",
  "feedUrl": "https://urlhaus.abuse.ch/downloads/json_online/",
  "value": "hxxps://bad[.]example/path",
  "type": "url",
  "observedAt": "2026-01-01T00:00:00.000Z",
  "firstSeen": "2026-01-01T00:00:00.000Z",
  "lastSeen": "2026-01-01T00:00:00.000Z",
  "tags": ["malware"],
  "categories": ["malware-distribution"],
  "family": "example-family",
  "cves": ["CVE-2026-0001"],
  "context": "short title/summary snippet, max 300 chars",
  "confidenceHint": 70
}
```

Only `sourceId`, `sourceCategory`, `value`, `observedAt` are mandatory. The
pipeline re-validates every value; crawler type hints are advisory.

### `run.json`
`CrawlRunSummary` from `src/types/ioc.ts`: per-source status (`ok`, `degraded`,
`failed`, `skipped`, `disabled`), record counts, request/byte counts, error
strings, timestamps and a top-level `degraded` flag. `--strict` fails the run
when any enabled required source fails; the release gate uses this file.

### `sources.json`
Snapshot of the effective source catalog (after CLI filters) including license
and redistribution flags. The builder joins it into `meta.json` sources.

## Stage 2 — pipeline → `public/data/v1/`

Outputs are relative to `public/data/v1/`:

| Path | Schema | Purpose |
| --- | --- | --- |
| `meta.json` | `IntelMeta` | entry point: counts, buckets, sources, geo, attribution |
| `lookup/<type>/<bucket>.json` | `LookupShard` | exact-match lookup, bucket = fnv1a32(normalized) % meta.buckets[type] |
| `feeds/<type>/index.json` | `FeedIndex` | totals, pages, facets |
| `feeds/<type>/<page>.json` | `FeedPage` | browsable page (page is 0-based) |
| `geo/countries.json` | `GeoStats` | world-map country aggregates |
| `sources.json` | `IntelSourceInfo[]` | full source catalog + health |
| `schema.json` | JSON Schema | published JSON Schema for `Indicator` |
| `openapi.yaml` | OpenAPI 3.1 | describes the static service (lookup algorithm + feed paths) |
| `checksums.json` | `{files: {path: sha256}}` | integrity manifest for clients |

Full exports (`exports/`) are generated into the release asset, not Pages:
`ip.jsonl.gz`, `domain.jsonl.gz`, `all.jsonl.gz`, `all.csv.gz`,
`stix-bundle.json.gz`, `misp-event.json.gz`, `manifest.json`.
The GitHub Actions sync workflow tars `data/v1` + `exports` into
`ioc-data.tar.gz` and publishes it on the `ioc-data` release; the deploy
workflow downloads it before `vite build`.

## Bucket function (must match UI and builder)

```
bucket = fnv1a32(normalize(value)) % bucketCount[type]
fnv1a32: 32-bit FNV-1a over UTF-8 (Math.imul based)
```

`normalize(value)` is the canonical form stored in `Indicator.value`
(lowercase punycode domain, canonical IP, normalized URL, lowercase hash).

## Service guarantees

- Only `redistribute: true` source indicators are published (others dropped and
  listed as excluded in source health statistics).
- `status: whitelisted` indicators are excluded from public feeds and lookup.
- `status: expired` indicators remain in exports/lookup when `includeExpired` is
  requested by the builder; default feed/lookup publishes active only.
- Every item carries at least one source with license/attribution metadata.
- `buildId` changes on every generated dataset; clients may use it for caching.
