# Pig IOC data model

This document describes the published dataset: the `Indicator` record, the
canonical normalization rules, lifecycle statuses, confidence/quality scoring and
the static artifact formats under `public/data/v1/`.

The frozen TypeScript contract lives in [`src/types/ioc.ts`](../src/types/ioc.ts);
the stage-1 hand-off between the crawler and this pipeline is documented in
[`PIPELINE-CONTRACT.md`](PIPELINE-CONTRACT.md). The classification/scoring
policy is described in [`METHODOLOGY.md`](METHODOLOGY.md); the HTTP surface in
[`API.md`](API.md).

## Indicator record

One normalized, deduplicated threat indicator. Published records are stored in
lookup shards and feed pages; the same object shape is used in exports.

| Field | Type | Description |
| --- | --- | --- |
| `value` | string | Canonical normalized value. Also the exact-match lookup key. |
| `type` | `IocType` | `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`, `cve`, `cidr`. |
| `defanged` | string | Display-safe form (`1[.]2[.]3[.]4`, `hxxps://evil[.]com/…`). |
| `categories` | `ThreatCategory[]` | One to four categories, most specific first. |
| `tags` | string[] | Source tags plus derived tags (lowercase, deduplicated). |
| `severity` | `Severity` | `critical`, `high`, `medium`, `low`, `info`. |
| `confidence` | integer 0-100 | Trust that the record is a real, malicious indicator. |
| `quality` | integer 0-100 | Analyst usefulness: validation strength, corroboration, specificity, recency, geo. |
| `sources` | `SourceRef[]` | Provenance (see below), one entry per source + feed/article URL. |
| `observations` | integer ≥ 1 | Number of crawler observations merged into this record. |
| `firstSeen` / `lastSeen` | ISO-8601 | Earliest/latest sighting across all sources. |
| `status` | `IocStatus` | `active`, `expired` (published by the sync workflow with `--include-expired`); `whitelisted` is never published. |
| `geo` | `GeoInfo?` | Country/city/coordinates/timezone from DB-IP Lite (IP records; domains when `--resolve-domains`). |
| `asn` | `AsnInfo?` | ASN number/org/country from DB-IP Lite ASN. |
| `cves` | string[]? | Related CVE ids extracted from the source context. |
| `family` | string? | Malware/campaign/actor family when known. |
| `related` | string[]? | Other canonical values observed in the same source record (max 8, sorted). |

### `SourceRef`

```jsonc
{
  "id": "abusech-feodo-ipblocklist-json",   // stable source id from sources/*.yaml
  "name": "abuse.ch Feodo Tracker — botnet C2 IP blocklist (JSON)",
  "category": "open-ioc",                    // SourceCategory
  "url": "https://feodotracker.abuse.ch/",   // source homepage
  "feedUrl": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
  "firstSeen": "2026-12-10T00:00:00.000Z",   // per-source sighting window
  "lastSeen": "2026-12-12T12:59:52.856Z",
  "confidence": 0,                            // crawler confidence hint (0-100, optional)
  "license": "CC0-1.0"                        // short licence label
}
```

`SourceRef` entries are deduplicated by `id + feedUrl`, so the same source can
contribute several entries when an indicator appears in several articles.

## Normalization rules

Every raw value is refanged and then parsed by a strict, type-specific
canonicalizer (`scripts/lib/canonical.mjs`). Invalid values are dropped and
counted in `meta.json.stats.dropReasons`.

| Type | Canonical form | Rules |
| --- | --- | --- |
| `ipv4` | dotted quad | strict octets 0-255, **leading zeros rejected** (`01.2.3.4` is invalid), no shorthand/ports. |
| `ipv6` | RFC 5952 | lowercase, no leading zeros in groups, longest zero run compressed (leftmost), IPv4-mapped addresses keep the mixed `::ffff:1.2.3.4` form, zone ids rejected. |
| `domain` | lowercase ASCII/punycode | IDN converted with the WHATWG URL parser (`bücher.de` → `xn--bcher-kva.de`), trailing dot and `*.` stripped, at least two labels, valid IANA public suffix (tldts), underscores/ports/schemes rejected, `.onion`/`.i2p` accepted as special-use. |
| `url` | absolute http(s) | scheme/host lowercased, IDN punycoded, default ports removed, dot segments resolved, fragment removed, credentials rejected, host re-validated as IP or domain. |
| `md5`/`sha1`/`sha256` | lowercase hex | exact length 32/40/64, optional `md5:`/`sha1:`/`sha256:` prefix must match, empty-payload hashes filtered as noise. |
| `cve` | `CVE-YYYY-NNNN…` | uppercase, 4-digit year ≥ 1999, 4-7 digit id; `CVE.2024.1234` accepted and normalized. |
| `cidr` | `network/prefix` | host bits masked (`1.2.3.4/24` → `1.2.3.0/24`), prefix 0-32 / 0-128, IPv4 prefixes < /8 and IPv6 < /16 rejected as too broad. |

Defanging (`hxxp`, `[.]`, `(.)`, `[dot]`, `[://]`, `[:]`, full-width dots,
`\\.`) is decoded before parsing. `defang()` produces the published display
form.

### Validation (`scripts/lib/validate.mjs`)

* **Bogons/reserved**: full IANA special-purpose IPv4 ranges (this-network,
  private, CGNAT, loopback, link-local, documentation, benchmarking,
  multicast, reserved, broadcast) and IPv6 ranges (unspecified, loopback,
  IPv4-mapped, NAT64, discard, Teredo, IETF protocol, benchmarking, AMT,
  AS112, ORCHID, documentation, 6to4, segment-routing SIDs, ULA, link-local,
  multicast). CIDRs fully contained in a bogon are rejected.
* **Domain noise**: reserved/special TLDs (`.local`, `.lan`, `.test`,
  `.invalid`, `.example`, `.arpa`, `.localhost`, `.internal`…), file-extension
  lookalikes (`.exe`, `.dll`, `.js`, `.zip`-adjacent artefacts…), version-like
  strings, single-label/localhost names.
* **URLs**: host must be a valid public IP or a valid domain (bogon hosts and
  local hosts are rejected).
* **Hashes/CVEs**: format and length checks; well-known empty-payload hashes are
  treated as noise.
* **Benign-infrastructure allowlist** (deliberately tiny, documented in
  `METHODOLOGY.md`): public DNS resolvers, major OS/update/CDN domains and a few
  standard test domains. Allowlisted values are dropped unless the source
  supplied strong malicious evidence (`confidenceHint ≥ 80` or an explicit
  malicious category/tag such as `c2`/`malware`/`phishing`); kept conflicts are
  tagged `allowlist-conflict`.

## Lifecycle status

| Status | Meaning | Published? |
| --- | --- | --- |
| `active` | `lastSeen` within the type TTL | yes (default) |
| `expired` | older than the TTL | only with `--include-expired` |
| `whitelisted` | source explicitly marked it benign/false-positive (`false-positive`, `benign`, `whitelist`, `误报`, `白名单`, …) | never |

Default TTLs (days): `ipv4` 30, `ipv6` 30, `domain` 90, `url` 30,
`md5`/`sha1`/`sha256` 365, `cve` 365, `cidr` 90. The reference timestamp is
`lastSeen`, falling back to `firstSeen`; records without any timestamp are
treated as expired. TTLs live in `scripts/data/source-reliability.mjs`
(`SCORE_DEFAULTS.ttlDays`).

## Confidence and quality

Both scores are fully deterministic, 0-100, and published with every record
(the exact formulas are in `METHODOLOGY.md#scoring`):

* **confidence** = `0.7 × source base` + corroboration bonus (2 sources +9,
  3 +14, 4 +18, 5+ +20) + structured-feed bonus (`+5` vs article `−6`) +
  recency adjustment (`+6` last week … `−15` older than a year).
  `source base` mixes the configurable source-reliability weight (75 %,
  seeded from source category + per-source overrides in
  `scripts/data/source-reliability.mjs`) with the crawler confidence hint (25 %).
* **quality** = validation strength by type (12-25) + 30 % of confidence +
  corroboration (max 15) + category specificity (5-8) + severity (1-10) +
  recency (0-10) + geo presence (IP 8, resolved domain 4).

## Static artifact formats

Everything is under `public/data/v1/` (relative to the deployed base URL):

| Path | Shape | Notes |
| --- | --- | --- |
| `meta.json` | `IntelMeta` + build statistics | Entry point: `buildId`, counts, adaptive bucket counts, source catalog, geo provenance, licence/attribution, export dumps. |
| `lookup/<type>/<bucket>.json` | `LookupShard` | `items[canonicalValue] = Indicator`. Only non-empty shards are written; a missing shard/404 means "not in this build". |
| `feeds/<type>/index.json` | `FeedIndex` | Total, page count, page size (250), category/source/country facets. |
| `feeds/<type>/<page>.json` | `FeedPage` | 0-based page, deterministic priority order. |
| `geo/countries.json` | `GeoStats` | Per-country counts with curated map centroids (Natural Earth-derived; MIT/PD). |
| `sources.json` | `IntelSourceInfo[]` | Same array as `meta.sources`: licence, attribution, redistribution flag, health, published indicator count, exclusions. |
| `schema.json` | JSON Schema 2020-12 | Validates one `Indicator` record. |
| `openapi.yaml` | OpenAPI 3.1 | Documents the static endpoints, lookup algorithm and release assets. |
| `checksums.json` | `{files: {path: sha256}}` | SHA-256 for every file in the directory (excluding itself). |
| `README.md` | Markdown | Human quickstart for the dataset directory. |

### Bucket algorithm

```
bucket = fnv1a32(utf8(normalizedValue)) % meta.buckets[type]
fnv1a32: h = 0x811c9dc5
         for byte in utf8(value): h ^= byte; h = (h * 0x01000193) mod 2^32
```

Bucket counts are **adaptive** (published in `meta.buckets`): a power of two
chosen from the type maximum (ipv4/domain 256, url 128, md5/sha1/sha256 64,
ipv6/cve/cidr 32) such that the average shard holds roughly 150 records; small
datasets use a single shard. Clients must never hard-code these numbers.

### Deterministic ordering

* Lookup shard items are sorted by canonical value (byte order).
* Feed pages are sorted by `quality` desc, `confidence` desc, `lastSeen` desc,
  type rank, canonical value. The verifier recomputes both orders.
* `generatedAt` comes from `--now` (fixed for the committed seed) and
  `buildId` is the first 16 hex chars of
  `sha256(generatedAt + "\n" + sorted type:value list)`.

## Releases and exports

`npm run data:build` also writes release exports to `.export-output/`
(not shipped on Pages, published on the `ioc-data` GitHub release):

| File | Format | Contents |
| --- | --- | --- |
| `all.jsonl.gz` | JSON Lines | Every published indicator, one JSON object per line. |
| `ip.jsonl.gz` | JSON Lines | `ipv4` + `ipv6` indicators. |
| `domain.jsonl.gz` | JSON Lines | `domain` indicators. |
| `all.csv.gz` | RFC 4180 CSV | Stable 24-column table (`value,defanged,type,categories,severity,confidence,quality,status,observations,firstSeen,lastSeen,sources,sourceIds,family,cves,country,countryCode,region,city,lat,lon,asn,asnOrg,related`); arrays are JSON-encoded cells. |
| `stix-bundle.json.gz` | STIX 2.1 | `identity` + one `indicator` per record (valid pattern per type; `x_pig_*` carries sources/geo/ASN/quality), plus `observed-data` + observable SCOs (`ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `file`, custom `x-pig-cve`/`x-pig-cidr`). |
| `misp-event.json.gz` | MISP 2.4 | One event, one attribute per indicator. Category/type pairs are always taken from the official MISP 2.4 category→type matrix (sources: `MISP/MISP` branch `2.4`, `app/Model/Attribute.php::generateCategoryDefinitions`, also exposed as `category_type_mappings` by `/attributes/describeTypes`); a semantic threat-category mapping is used only when the resulting pair is valid, otherwise a safe per-type default (e.g. hashes → Payload delivery, IP/domain/url → Network activity, vulnerability → External analysis, text/CIDR → Other/Network activity). First/last seen, TLP and provenance tags are attached. |
| `manifest.json` | JSON | Counts, per-file size/SHA-256, licences, geo provenance, attribution. |

All exported datasets contain the same published indicator set as the static
artifacts (the sync workflow uses `--include-expired`, so historical/curated records appear with `expired` status).

## Licensing

The aggregated dataset is redistributed under **each source's own licence**
(mostly CC0-1.0, CC-BY-4.0 and public-domain government works; see
`meta.sources[].license` / `licenseUrl` / `attribution`). Sources configured
with `redistribute: false` are used only for analysis and are never included
in published data; they are listed with `excluded: true` and contribute zero
indicators.

Geo data: **DB-IP Lite** (City + ASN), licensed **CC BY 4.0**. Required
attribution is published in `meta.geo.attribution` and `meta.attribution`:

> IP Geolocation by DB-IP (https://db-ip.com)

Map country centroids: derived from the `world-countries-centroids` dataset
(MIT, from Natural Earth public-domain boundaries); see
[`scripts/data/country-centroids.mjs`](../scripts/data/country-centroids.mjs).

The seed dataset is a deterministic snapshot built from
`scripts/data/seed-observations.json` (real indicators from
redistribution-compatible feeds, with attribution), `seed-sources.json`
(catalog snapshot) and `seed-geo.json` (frozen DB-IP lookups) — see
`npm run data:seed` and `DEPLOYMENT.md`.
