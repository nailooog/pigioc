# Pig IOC static data (v1)

Build `3b257f7424f428f4` generated 2026-12-12T00:00:00.000Z.

This directory is a static, read-only API. Everything is JSON (or YAML for
the OpenAPI description); full dumps are published on the `ioc-data` GitHub
release. See [`docs/API.md`](https://github.com/nailooog/pigioc/blob/main/docs/API.md).

## Contents

| Path | Description |
| --- | --- |
| `meta.json` | counts, adaptive bucket counts, sources, geo provenance, licence |
| `lookup/<type>/<bucket>.json` | exact-match lookup shards |
| `feeds/<type>/index.json` | feed index and facets |
| `feeds/<type>/<page>.json` | 250 indicators per page (0-based) |
| `geo/countries.json` | per-country counts and map centroids |
| `sources.json` | source catalog with licence, attribution and health |
| `schema.json` | JSON Schema for one indicator |
| `openapi.yaml` | OpenAPI 3.1 description of this API |
| `checksums.json` | SHA-256 for every file in this directory |

- indicators: **228** (195 active)
- sources: **6**
- countries with geolocated indicators: **23**
- geo: DB-IP — IP Geolocation by DB-IP (https://db-ip.com) (CC BY 4.0)

## Lookup quickstart

```js
const value = '1.2.3.4'
const type = 'ipv4'
const meta = await (await fetch('meta.json')).json()
let h = 0x811c9dc5
for (const byte of new TextEncoder().encode(value)) {
  h ^= byte
  h = Math.imul(h, 0x01000193) >>> 0
}
const bucket = h % meta.buckets[type]
const shard = await (await fetch(`lookup/${type}/${bucket}.json`)).json()
const indicator = shard.items[value]
```

## Licences and attribution

- IP Geolocation by DB-IP (https://db-ip.com)
- abuse.ch community datasets (CC0 1.0)
- CISA Known Exploited Vulnerabilities catalog — U.S. Government work, public domain
- malware-filter project by Ming Di Leom (MIT); upstream data URLhaus by abuse.ch (CC0)
- SecOps-Institute Tor-IP-Addresses (MIT); relay data from the Tor network via dan.me.uk / Tor Project
- TweetFeed by 0xDanielLopez, CC0 1.0
