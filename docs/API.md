# Pig IOC static API

Pig IOC is serverless: the data API is a set of static files published on
GitHub Pages and mirrored in the `ioc-data` GitHub release. There is no
authentication, no tracking and no server to run. A client fetches one small
metadata file plus one hash-bucket shard or feed page per interaction.

* Dataset overview and schemas: [`DATA-MODEL.md`](DATA-MODEL.md)
* Scoring/validation/dedupe policy: [`METHODOLOGY.md`](METHODOLOGY.md)
* Copy-paste client helpers: [`EXAMPLES.md`](EXAMPLES.md)
* Deploying a fork: [`DEPLOYMENT.md`](DEPLOYMENT.md)

## Data origin

The deployed UI reads data from `<site base>/data/v1/` by default (same origin);
`VITE_DATA_BASE` can point it at another host, e.g. a local
`npm run serve` instance.

## Endpoints

All paths are relative to the data root (e.g. `https://<host>/pigioc/data/v1/`).

| Endpoint | Description |
| --- | --- |
| `GET meta.json` | `IntelMeta`: build id/time, counts, adaptive bucket counts, source catalog, geo provenance, licence and attribution, optional export dumps |
| `GET lookup/<type>/<bucket>.json` | exact-match shard: `{schema, type, bucket, generatedAt, items}` with `items[canonicalValue] = Indicator` |
| `GET feeds/<type>/index.json` | feed total/pages/page size + category/source/country facets |
| `GET feeds/<type>/<page>.json` | one browsable page (0-based, 250 indicators) |
| `GET geo/countries.json` | per-country counts + representative map centroid |
| `GET sources.json` | full source catalog with licence, attribution, redistribution flag and crawl health |
| `GET schema.json` | JSON Schema (draft 2020-12) for one `Indicator` |
| `GET openapi.yaml` | OpenAPI 3.1 description of this API (machine-readable) |
| `GET checksums.json` | SHA-256 for every file in the dataset directory |
| `GET README.md` | human quickstart for the dataset directory |

Published types: `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`,
`cve`, `cidr`. Only types present in the build appear in `meta.buckets` and
`feeds/`.

### Exact-match lookup algorithm

The canonical frozen algorithm (also documented in `openapi.yaml` and
implemented by the UI in `src/utils/fnv1a32.ts`):

1. Canonicalize the user input (see `DATA-MODEL.md#normalization-rules`) and
   determine its type.
2. Fetch `meta.json` (cache it per `buildId`) and read
   `meta.buckets[type]`. Bucket counts are adaptive — never hard-code them.
3. Compute the 32-bit FNV-1a hash over the UTF-8 bytes of the canonical value
   and take it modulo the bucket count:
   `bucket = fnv1a32(normalized) % meta.buckets[type]`.
4. Fetch `lookup/<type>/<bucket>.json`; the indicator is
   `shard.items[normalized]`.

Only non-empty shards are written, so a **404 on a shard means "not present in
this build"** (not an error). Records marked `expired` are only present when the
dataset was built with `--include-expired`; `whitelisted` records are never
published.

```js
// Browser / Node 18+: full example (see docs/EXAMPLES.md for a typed helper)
const value = '1.2.3.4'
const type = 'ipv4'
const meta = await (await fetch('data/v1/meta.json')).json()
let h = 0x811c9dc5
for (const byte of new TextEncoder().encode(value)) {
  h ^= byte
  h = Math.imul(h, 0x01000193) >>> 0
}
const bucket = h % meta.buckets[type]
const shard = await (await fetch(`data/v1/lookup/${type}/${bucket}.json`)).json()
const indicator = shard.items[value] ?? null
```

JSON files are immutable for a given `buildId`, so clients may cache them
aggressively (the UI uses a build-scoped cache) and poll `meta.json` for new
builds.

### Local convenience service

`npm run serve` runs a tiny zero-dependency HTTP server over `public/data/v1`
with CORS and a server-side lookup endpoint (not part of the static
deployment):

```bash
npm run data:build        # or: npm run data:seed
npm run serve             # http://127.0.0.1:8787
curl http://127.0.0.1:8787/health
curl http://127.0.0.1:8787/api/v1/meta.json
curl "http://127.0.0.1:8787/api/v1/query?value=1.2.3.4&type=ipv4"
curl "http://127.0.0.1:8787/api/v1/query?value=hxxps://bad[.]example/x"
```

`/api/v1/*` mirrors the static paths; `/api/v1/query` canonicalizes the value,
resolves the bucket server-side and returns
`{found: true, query, buildId, indicator}` or a JSON 404.

## Full exports (release assets)

The `ioc-data` GitHub release is refreshed by the sync workflow:

| Asset | Contents |
| --- | --- |
| `ioc-data.tar.gz` | the complete `data/v1` tree (same files served by Pages) |
| `ioc-data.tar.gz.sha256` | checksum for the download |
| `manifest.json` | counts, per-file SHA-256, licences, geo provenance, attribution |
| `exports/all.jsonl.gz` | every published indicator as JSON Lines |
| `exports/ip.jsonl.gz` | IPv4 + IPv6 indicators |
| `exports/domain.jsonl.gz` | domain indicators |
| `exports/all.csv.gz` | 24-column CSV (arrays JSON-encoded) |
| `exports/stix-bundle.json.gz` | STIX 2.1 bundle (indicators + observed-data + sources/geo) |
| `exports/misp-event.json.gz` | MISP 2.4 event (attributes + provenance tags) |

Release URL (default repository):
`https://github.com/nailooog/pigioc/releases/tag/ioc-data`.
Fork deployments can point at their own release; the deploy workflow downloads
its own repository's asset automatically.

## Build metadata fields

Useful `meta.json` fields for clients:

| Field | Meaning |
| --- | --- |
| `schema` | dataset schema version (currently `1`) |
| `generatedAt` | ISO timestamp of the build |
| `buildId` | deterministic 16-hex id (content + timestamp) — use as cache key |
| `counts` | totals; `byCategory`/`bySeverity` are facet counts (a record with two categories counts in both) |
| `buckets` | adaptive shard counts per published type (lookup contract) |
| `feedPageSize` | 250 |
| `sources` / `sources.json` | source catalog with licence/attribution/redistribution/health |
| `geo` | geo database provenance: provider, CC BY 4.0 licence, attribution, updated timestamp |
| `license` | aggregated-dataset licence summary (per-source licences apply, including CC BY-SA share-alike sources and the curated overlay) |
| `attribution` | required attribution lines (geo first, then source attributions) |
| `dumps` | release asset names/sizes/SHA-256 for the full exports |
| `stats` | build provenance: observation/dropped counts, drop reasons, redistribution exclusions, quality gate and cap statistics, geo coverage |

## Terms, licences and attribution

* Indicator data is republished under **each source's own licence**; the
  per-source licence, licence URL and required attribution are published in
  `meta.sources` / `sources.json` and carried on every indicator's
  `sources[]`. See also the repository's `docs/SOURCES.md`.
* Only indicators from `redistribute: true` sources are published.
  Redistribution-disabled sources are listed with `excluded: true` and zero
  indicators.
* Geo data is **DB-IP Lite**, licensed **CC BY 4.0**. Required attribution:

  > IP Geolocation by DB-IP (https://db-ip.com)

* The dataset is provided as-is for defensive research; verify indicators before
  enforcement, and respect each upstream feed's terms when redistributing
  derived data.
