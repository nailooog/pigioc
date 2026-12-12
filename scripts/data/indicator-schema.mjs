/**
 * Published JSON Schema for one `Indicator` record (`data/v1/schema.json`).
 *
 * The schema mirrors the frozen TypeScript contract in `src/types/ioc.ts`
 * (JSON Schema draft 2020-12). It is generated at build time so consumers can
 * validate records offline.
 */

export const IOC_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve', 'cidr']
export const THREAT_CATEGORIES = [
  'c2',
  'malware',
  'malware-distribution',
  'phishing',
  'botnet',
  'scanner',
  'spam',
  'tor',
  'proxy',
  'ransomware',
  'exploit',
  'apt',
  'bruteforce',
  'suspicious',
  'other',
]
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const IOC_STATUSES = ['active', 'expired', 'whitelisted']
export const SOURCE_CATEGORIES = ['open-ioc', 'cert', 'government', 'vendor', 'community', 'wechat', 'research']

/**
 * Build the Indicator JSON Schema.
 * @param {{generatedAt: string}} [options]
 * @returns {object}
 */
export function buildIndicatorSchema(options = {}) {
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'https://github.com/nailooog/pigioc/data/v1/schema.json',
    title: 'Pig IOC Indicator',
    description:
      'One normalized, deduplicated threat indicator as published by the Pig IOC static API ' +
      `(generated ${options.generatedAt ?? 'at build time'}).`,
    type: 'object',
    additionalProperties: false,
    required: [
      'value',
      'type',
      'categories',
      'tags',
      'severity',
      'confidence',
      'quality',
      'sources',
      'observations',
      'firstSeen',
      'lastSeen',
      'status',
    ],
    properties: {
      value: {
        type: 'string',
        description: 'Canonical normalized value (also the lookup key).',
        minLength: 1,
        maxLength: 4096,
      },
      type: { $ref: '#/$defs/iocType' },
      defanged: {
        type: 'string',
        description: 'Defanged display form (e.g. "1[.]2[.]3[.]4").',
      },
      categories: {
        type: 'array',
        description: 'Threat categories, most specific first.',
        items: { $ref: '#/$defs/threatCategory' },
        minItems: 1,
        uniqueItems: true,
      },
      tags: { type: 'array', items: { type: 'string' }, uniqueItems: true },
      severity: { $ref: '#/$defs/severity' },
      confidence: { type: 'integer', minimum: 0, maximum: 100 },
      quality: { type: 'integer', minimum: 0, maximum: 100 },
      sources: {
        type: 'array',
        items: { $ref: '#/$defs/sourceRef' },
        minItems: 1,
      },
      observations: { type: 'integer', minimum: 1 },
      firstSeen: { type: 'string', format: 'date-time' },
      lastSeen: { type: 'string', format: 'date-time' },
      status: { $ref: '#/$defs/iocStatus' },
      geo: { $ref: '#/$defs/geoInfo' },
      asn: { $ref: '#/$defs/asnInfo' },
      cves: {
        type: 'array',
        items: { type: 'string', pattern: '^CVE-[0-9]{4}-[0-9]{4,7}$' },
        uniqueItems: true,
      },
      family: { type: 'string', minLength: 1, maxLength: 120 },
      related: { type: 'array', items: { type: 'string' }, uniqueItems: true, maxItems: 8 },
    },
    $defs: {
      iocType: { type: 'string', enum: IOC_TYPES },
      threatCategory: { type: 'string', enum: THREAT_CATEGORIES },
      severity: { type: 'string', enum: SEVERITIES },
      iocStatus: { type: 'string', enum: IOC_STATUSES },
      sourceCategory: { type: 'string', enum: SOURCE_CATEGORIES },
      sourceRef: {
        type: 'object',
        additionalProperties: false,
        required: ['id'],
        properties: {
          id: { type: 'string', minLength: 1 },
          name: { type: 'string' },
          category: { $ref: '#/$defs/sourceCategory' },
          url: { type: 'string', format: 'uri' },
          feedUrl: { type: 'string', format: 'uri' },
          firstSeen: { type: 'string', format: 'date-time' },
          lastSeen: { type: 'string', format: 'date-time' },
          confidence: { type: 'integer', minimum: 0, maximum: 100 },
          license: { type: 'string' },
          attribution: { type: 'string' },
        },
      },
      geoInfo: {
        type: 'object',
        additionalProperties: false,
        properties: {
          country: { type: 'string' },
          countryCode: { type: 'string', pattern: '^[A-Z]{2}$' },
          region: { type: 'string' },
          city: { type: 'string' },
          lat: { type: 'number', minimum: -90, maximum: 90 },
          lon: { type: 'number', minimum: -180, maximum: 180 },
          accuracyKm: { type: 'number', minimum: 0 },
          timezone: { type: 'string' },
        },
      },
      asnInfo: {
        type: 'object',
        additionalProperties: false,
        properties: {
          asn: { type: 'integer', minimum: 0 },
          org: { type: 'string' },
          countryCode: { type: 'string', pattern: '^[A-Z]{2}$' },
        },
      },
    },
  }
}
