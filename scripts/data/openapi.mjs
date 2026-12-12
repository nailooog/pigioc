/**
 * OpenAPI 3.1 description of the static data service (`data/v1/openapi.yaml`).
 *
 * Generated at build time so the documented counts/attribution/bucket table
 * match the deployed dataset. The static service has no request parameters
 * (everything is a file path), so schemas reference the published JSON Schema.
 *
 * Generated as hand-maintained YAML text: keeping it readable matters more than
 * machine construction, and `scripts/data/verify.mjs` parses it with the YAML
 * parser to guarantee validity.
 */

function yamlEscape(text) {
  return String(text).replace(/\\/g, '\\\\').replace(/"/g, '\\"')
}

/**
 * @param {{
 *   generatedAt: string,
 *   buildId: string,
 *   counts: {indicators: number, byType: Record<string, number>},
 *   buckets: Record<string, number>,
 *   feedPageSize: number,
 *   geo: object,
 *   license: {name: string, url: string},
 *   attribution: string[],
 *   baseUrl: string,
 * }} options
 * @returns {string}
 */
export function buildOpenApi(options) {
  const bucketLines = Object.entries(options.buckets)
    .map(([type, count]) => `        ${type}: ${count}`)
    .join('\n')
  const typeLines = Object.entries(options.counts.byType)
    .map(([type, count]) => `        ${type}: ${count}`)
    .join('\n')
  const attributionLines = options.attribution.map((line) => `      - "${yamlEscape(line)}"`).join('\n')

  return `openapi: 3.1.0
info:
  title: Pig IOC Static Data API
  version: 1.0.0
  description: |
    Read-only, serverless threat-intelligence API served as static JSON files.

    Dataset build: ${options.buildId} (generated ${options.generatedAt}).
    ${options.counts.indicators} published indicators across ${Object.keys(options.counts.byType).length} indicator types.

    **Exact-match lookup algorithm**

    1. Canonicalize the user input (IP, domain, URL, hash, CVE or CIDR).
    2. Fetch \`meta.json\` and read \`buckets[type]\` (bucket counts are adaptive,
       never hard-code them).
    3. Compute the 32-bit FNV-1a hash over the UTF-8 bytes of the canonical
       value and take it modulo the bucket count:
       \`bucket = fnv1a32(normalized) % buckets[type]\`.
    4. Fetch \`lookup/<type>/<bucket>.json\` and read \`items[normalized]\`.
       Individual shard files exist only when non-empty: a missing shard (404)
       means the indicator is not present.

    Static hosting: paths are relative to the data root. JSON files are
    immutable per build, so clients may cache them by \`buildId\`.

    Data licenses are per source (see \`sources.json\`); geo data is DB-IP Lite
    under CC BY 4.0.
  license:
    name: ${yamlEscape(options.license.name)}
    url: ${options.license.url}
  contact:
    name: Pig IOC
    url: https://github.com/nailooog/pigioc
servers:
  - url: ${options.baseUrl}
    description: Static data root (GitHub Pages or local \`npm run serve\`)
tags:
  - name: metadata
  - name: lookup
  - name: feeds
  - name: geo
  - name: sources
paths:
  /meta.json:
    get:
      tags: [metadata]
      operationId: getMeta
      summary: Dataset metadata
      description: Build id, counts, adaptive bucket counts, source catalog, geo provenance, license and attribution.
      responses:
        '200':
          description: Dataset metadata
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/IntelMeta'
  /lookup/{type}/{bucket}.json:
    get:
      tags: [lookup]
      operationId: getLookupShard
      summary: Exact-match lookup shard
      description: |
        Items keyed by canonical value. A shard is written only when at least one
        indicator hashes into it; missing shards mean "not present".
      parameters:
        - name: type
          in: path
          required: true
          schema:
            $ref: '#/components/schemas/IocType'
        - name: bucket
          in: path
          required: true
          schema:
            type: integer
            minimum: 0
            description: 0 <= bucket < meta.buckets[type]
      responses:
        '200':
          description: Lookup shard
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/LookupShard'
        '404':
          description: Shard does not exist (indicator absent)
  /feeds/{type}/index.json:
    get:
      tags: [feeds]
      operationId: getFeedIndex
      summary: Feed index and facets
      parameters:
        - $ref: '#/components/parameters/FeedType'
      responses:
        '200':
          description: Feed index
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/FeedIndex'
  /feeds/{type}/{page}.json:
    get:
      tags: [feeds]
      operationId: getFeedPage
      summary: Browsable indicator page (0-based)
      parameters:
        - $ref: '#/components/parameters/FeedType'
        - name: page
          in: path
          required: true
          schema:
            type: integer
            minimum: 0
            description: 0-based page index, page size ${options.feedPageSize}
      responses:
        '200':
          description: Feed page
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/FeedPage'
        '404':
          description: Page out of range
  /geo/countries.json:
    get:
      tags: [geo]
      operationId: getCountryStats
      summary: Per-country indicator counts with map centroids
      responses:
        '200':
          description: Country aggregates
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/GeoStats'
  /sources.json:
    get:
      tags: [sources]
      operationId: getSources
      summary: Full source catalog with license, redistribution and health
      responses:
        '200':
          description: Source catalog
          content:
            application/json:
              schema:
                type: array
                items:
                  $ref: '#/components/schemas/IntelSourceInfo'
  /schema.json:
    get:
      tags: [metadata]
      operationId: getIndicatorSchema
      summary: JSON Schema for one Indicator record
      responses:
        '200':
          description: JSON Schema (draft 2020-12)
          content:
            application/json:
              schema:
                type: object
  /checksums.json:
    get:
      tags: [metadata]
      operationId: getChecksums
      summary: SHA-256 checksums for every published file
      responses:
        '200':
          description: Checksum manifest
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Checksums'
components:
  parameters:
    FeedType:
      name: type
      in: path
      required: true
      schema:
        $ref: '#/components/schemas/IocType'
  schemas:
    IocType:
      type: string
      enum: [ipv4, ipv6, domain, url, md5, sha1, sha256, cve, cidr]
    Indicator:
      $ref: ./schema.json
    SourceRef:
      type: object
      required: [id]
      properties:
        id: { type: string }
        name: { type: string }
        category: { type: string }
        url: { type: string, format: uri }
        feedUrl: { type: string, format: uri }
        firstSeen: { type: string, format: date-time }
        lastSeen: { type: string, format: date-time }
        confidence: { type: integer, minimum: 0, maximum: 100 }
        license: { type: string }
        attribution: { type: string }
    GeoInfo:
      type: object
      properties:
        country: { type: string }
        countryCode: { type: string }
        region: { type: string }
        city: { type: string }
        lat: { type: number }
        lon: { type: number }
        accuracyKm: { type: number }
        timezone: { type: string }
    AsnInfo:
      type: object
      properties:
        asn: { type: integer }
        org: { type: string }
        countryCode: { type: string }
    IntelMeta:
      type: object
      required: [schema, generatedAt, buildId, counts, buckets, feedPageSize, sources, geo, license, attribution]
      properties:
        schema: { type: integer, const: 1 }
        generatedAt: { type: string, format: date-time }
        buildId: { type: string }
        counts:
          type: object
          properties:
            indicators: { type: integer }
            active: { type: integer }
            byType: { type: object, additionalProperties: { type: integer } }
            byCategory: { type: object, additionalProperties: { type: integer } }
            bySeverity: { type: object, additionalProperties: { type: integer } }
            byCountry: { type: object, additionalProperties: { type: integer } }
            sources: { type: integer }
        buckets: { type: object, additionalProperties: { type: integer } }
        feedPageSize: { type: integer }
        sources:
          type: array
          items:
            $ref: '#/components/schemas/IntelSourceInfo'
        geo: { type: object }
        license: { type: object }
        attribution: { type: array, items: { type: string } }
        dumps:
          type: array
          items: { type: object }
    IntelSourceInfo:
      type: object
      required: [id, name, category, format, redistribute, enabled, status]
      properties:
        id: { type: string }
        name: { type: string }
        category: { type: string }
        homepage: { type: string }
        feedUrl: { type: string }
        format: { type: string }
        language: { type: string }
        license: { type: string }
        licenseUrl: { type: string }
        attribution: { type: string }
        redistribute: { type: boolean }
        enabled: { type: boolean }
        status: { type: string, enum: [ok, degraded, failed, skipped, disabled] }
        lastRun: { type: string }
        lastSuccess: { type: string }
        indicators: { type: integer }
        error: { type: string }
    LookupShard:
      type: object
      required: [schema, type, bucket, generatedAt, items]
      properties:
        schema: { type: integer, const: 1 }
        type: { $ref: '#/components/schemas/IocType' }
        bucket: { type: integer }
        generatedAt: { type: string, format: date-time }
        items:
          type: object
          additionalProperties:
            $ref: '#/components/schemas/Indicator'
    FeedIndex:
      type: object
      required: [schema, type, total, pages, pageSize, generatedAt, categories, sources, countries]
      properties:
        schema: { type: integer, const: 1 }
        type: { $ref: '#/components/schemas/IocType' }
        total: { type: integer }
        pages: { type: integer }
        pageSize: { type: integer }
        generatedAt: { type: string, format: date-time }
        categories: { type: object, additionalProperties: { type: integer } }
        sources: { type: object, additionalProperties: { type: integer } }
        countries: { type: object, additionalProperties: { type: integer } }
    FeedPage:
      type: object
      required: [schema, type, page, pageSize, total, generatedAt, items]
      properties:
        schema: { type: integer, const: 1 }
        type: { $ref: '#/components/schemas/IocType' }
        page: { type: integer }
        pageSize: { type: integer }
        total: { type: integer }
        generatedAt: { type: string, format: date-time }
        items:
          type: array
          items:
            $ref: '#/components/schemas/Indicator'
    GeoCountryStat:
      type: object
      required: [code, name, count, lat, lon]
      properties:
        code: { type: string }
        name: { type: string }
        count: { type: integer }
        lat: { type: number }
        lon: { type: number }
    GeoStats:
      type: object
      required: [schema, generatedAt, total, countries]
      properties:
        schema: { type: integer, const: 1 }
        generatedAt: { type: string, format: date-time }
        total: { type: integer }
        countries:
          type: array
          items:
            $ref: '#/components/schemas/GeoCountryStat'
    Checksums:
      type: object
      required: [schema, generatedAt, algorithm, files]
      properties:
        schema: { type: integer, const: 1 }
        generatedAt: { type: string, format: date-time }
        algorithm: { type: string, const: sha256 }
        files:
          type: object
          additionalProperties: { type: string }
x-pig-build:
  buildId: "${options.buildId}"
  generatedAt: "${options.generatedAt}"
  feedPageSize: ${options.feedPageSize}
  countsByType:
${typeLines}
  buckets:
${bucketLines}
  geo:
    provider: "${yamlEscape(options.geo.provider)}"
    license: "${yamlEscape(options.geo.license)}"
    attribution: "${yamlEscape(options.geo.attribution)}"
    updatedAt: "${options.geo.updatedAt ?? ''}"
  attribution:
${attributionLines}
x-pig-release-assets:
  tag: ioc-data
  description: >-
    Full dumps are published on the GitHub release named ioc-data:
    ioc-data.tar.gz (data/v1 tree), exports/all.jsonl.gz, exports/ip.jsonl.gz,
    exports/domain.jsonl.gz, exports/all.csv.gz, exports/stix-bundle.json.gz,
    exports/misp-event.json.gz and exports/manifest.json (counts + SHA-256).
  baseUrl: https://github.com/nailooog/pigioc/releases/download/ioc-data
x-pig-lookup-algorithm: |
  bucket = fnv1a32(utf8(normalized)) % meta.buckets[type]
  fnv1a32: h = 0x811c9dc5; for byte in utf8(normalized): h ^= byte; h = (h * 0x01000193) mod 2^32
`
}
