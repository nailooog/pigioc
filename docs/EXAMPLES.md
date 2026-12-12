# Client examples

Small, dependency-free helpers for consuming the Pig IOC static API. The
algorithm is frozen in [`API.md`](API.md#exact-match-lookup-algorithm); this
page shows the client side.

## Lookup helper (browser or Node 18+)

```js
const DATA_ROOT = '/pigioc/data/v1' // or VITE_DATA_BASE

const encoder = new TextEncoder()

/** 32-bit FNV-1a over UTF-8 bytes (must match the pipeline). */
function fnv1a32(value) {
  let hash = 0x811c9dc5
  for (const byte of encoder.encode(value)) {
    hash ^= byte
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

let metaCache = null
async function loadMeta() {
  if (!metaCache) {
    metaCache = await fetch(`${DATA_ROOT}/meta.json`).then((response) => {
      if (!response.ok) throw new Error(`meta.json: HTTP ${response.status}`)
      return response.json()
    })
  }
  return metaCache
}

/**
 * Exact-match indicator lookup.
 * @param {string} type canonical type (`ipv4`, `domain`, `url`, …)
 * @param {string} value canonical normalized value
 */
async function lookup(type, value) {
  const meta = await loadMeta()
  const buckets = meta.buckets[type]
  if (!buckets) return null // type not published in this build
  const bucket = fnv1a32(value) % buckets
  const response = await fetch(`${DATA_ROOT}/lookup/${type}/${bucket}.json`)
  if (response.status === 404) return null // shard missing => not present
  if (!response.ok) throw new Error(`lookup shard: HTTP ${response.status}`)
  const shard = await response.json()
  return shard.items[value] ?? null
}

// usage
const indicator = await lookup('ipv4', '1.2.3.4')
```

> Canonicalize user input first: lowercase domains/punycode, canonical IPs
> (reject leading-zero IPv4), strip URL fragments/default ports, decode
> defanging (`[.]` → `.`). The UI does this in `src/utils/indicator.ts`; a
> ready-made canonicalizer is not shipped with the static data.

## Feed browsing

```js
async function firstFeedPage(type) {
  const index = await fetch(`${DATA_ROOT}/feeds/${type}/index.json`).then((r) => r.json())
  const pages = []
  for (let page = 0; page < index.pages; page += 1) {
    pages.push(await fetch(`${DATA_ROOT}/feeds/${type}/${page}.json`).then((r) => r.json()))
  }
  return { index, items: pages.flatMap((page) => page.items) }
}
```

Feed pages are ordered by quality/recency and can be large; fetch pages lazily
and cache by `meta.buildId`.

## Build-aware caching

```js
let observedBuild = null
async function refreshIfNewBuild(onNewBuild) {
  const meta = await fetch(`${DATA_ROOT}/meta.json`, { cache: 'no-cache' }).then((r) => r.json())
  if (meta.buildId !== observedBuild) {
    observedBuild = meta.buildId
    await onNewBuild(meta)
  }
}
```

Every JSON artifact is immutable for a `buildId`, so URL-keyed caches (HTTP or
in-memory) can live until `buildId` changes.

## Downloading the full dataset

```js
// release asset, refreshed every 6 hours
const RELEASE = 'https://github.com/nailooog/pigioc/releases/download/ioc-data'
const response = await fetch(`${RELEASE}/exports/all.jsonl.gz`)
// Node: zlib.createGunzip(); browsers: DecompressionStream('gzip')
```

See [`API.md`](API.md#full-exports-release-assets) for the asset list and
`manifest.json` (counts/checksums/licences).
