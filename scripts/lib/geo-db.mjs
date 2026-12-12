/**
 * Offline geo database access (DB-IP Lite City + ASN MMDB).
 *
 * The databases are downloaded by `scripts/geo/update.mjs` into `.geo-cache/`
 * (gitignored) and opened lazily by the build. Attribution is required:
 *
 *   IP Geolocation by DB-IP (https://db-ip.com)
 *   DB-IP Lite is licensed under CC BY 4.0
 *
 * This module never throws when the databases are absent: it returns readers
 * set to null plus human-readable warnings. Callers that pass
 * `requireGeo: true` turn that into a hard failure.
 */
import fs from 'node:fs'
import path from 'node:path'
import { Reader } from 'maxmind'

export const GEO_PROVIDER = 'DB-IP'
export const GEO_ATTRIBUTION = 'IP Geolocation by DB-IP (https://db-ip.com)'
export const GEO_LICENSE = {
  name: 'CC BY 4.0',
  url: 'https://creativecommons.org/licenses/by/4.0/',
}

/** Expected file names inside the geo cache directory. */
export const GEO_CACHE_FILES = {
  city: 'city.mmdb',
  asn: 'asn.mmdb',
  metadata: 'metadata.json',
}

/**
 * Read the cache metadata written by `scripts/geo/update.mjs`.
 * @param {string} geoDir
 * @returns {object|null}
 */
export function readGeoMetadata(geoDir) {
  const file = path.join(geoDir, GEO_CACHE_FILES.metadata)
  try {
    const text = fs.readFileSync(file, 'utf8')
    const parsed = JSON.parse(text)
    if (!parsed || typeof parsed !== 'object' || parsed.schema !== 1) return null
    return parsed
  } catch {
    return null
  }
}

/**
 * Synchronously inspect a geo cache directory.
 * @param {string} geoDir
 * @param {{requireGeo?: boolean}} [options]
 * @returns {{
 *   geoDir: string,
 *   cityPath: string,
 *   asnPath: string,
 *   metadata: object|null,
 *   hasCity: boolean,
 *   hasAsn: boolean,
 *   available: boolean,
 *   warnings: string[],
 * }}
 */
export function inspectGeoCache(geoDir, options = {}) {
  const cityPath = path.join(geoDir, GEO_CACHE_FILES.city)
  const asnPath = path.join(geoDir, GEO_CACHE_FILES.asn)
  const metadata = readGeoMetadata(geoDir)
  const hasCity = safeIsFile(cityPath)
  const hasAsn = safeIsFile(asnPath)
  const warnings = []
  if (!hasCity) {
    warnings.push(
      `geo city database not found at ${cityPath} — IP indicators will be published without geo/ASN (run npm run geo:update)`,
    )
  }
  if (!hasAsn) {
    warnings.push(`geo ASN database not found at ${asnPath} — ASN enrichment disabled (run npm run geo:update)`)
  }
  if (!metadata && (hasCity || hasAsn)) {
    warnings.push('geo cache metadata.json missing — attribution will use built-in DB-IP defaults')
  }
  return {
    geoDir,
    cityPath,
    asnPath,
    metadata,
    hasCity,
    hasAsn,
    available: hasCity,
    warnings,
    requireGeo: Boolean(options.requireGeo),
  }
}

function safeIsFile(file) {
  try {
    return fs.statSync(file).isFile()
  } catch {
    return false
  }
}

/**
 * Open MMDB readers synchronously. Missing/corrupt databases degrade to null
 * readers with warnings; never throws unless `requireGeo` is set.
 *
 * @param {string} geoDir
 * @param {{requireGeo?: boolean}} [options]
 * @returns {{city: Reader|null, asn: Reader|null, metadata: object|null,
 *   available: boolean, warnings: string[], close: () => void}}
 */
export function openGeoReaders(geoDir, options = {}) {
  const inspection = inspectGeoCache(geoDir, options)
  const warnings = [...inspection.warnings]
  let city = null
  let asn = null

  if (inspection.hasCity) {
    try {
      city = openReaderBuffer(fs.readFileSync(inspection.cityPath))
    } catch (error) {
      warnings.push(`failed to open geo city database: ${error.message}`)
    }
  }
  if (inspection.hasAsn) {
    try {
      asn = openReaderBuffer(fs.readFileSync(inspection.asnPath))
    } catch (error) {
      warnings.push(`failed to open geo ASN database: ${error.message}`)
    }
  }

  const available = Boolean(city)
  if (options.requireGeo && !available) {
    const error = new Error(
      `Geo database required but unusable: ${warnings.join('; ') || 'no database found'}`,
    )
    error.code = 'GEO_UNAVAILABLE'
    throw error
  }

  return {
    city,
    asn,
    metadata: inspection.metadata,
    available,
    warnings,
    close() {
      try {
        city?.close?.()
      } catch {
        /* ignore */
      }
      try {
        asn?.close?.()
      } catch {
        /* ignore */
      }
    },
  }
}

/** Extract the English display name from a maxmind localized-names object. */
function englishName(names) {
  if (!names || typeof names !== 'object') return undefined
  return names.en ?? names['en-US'] ?? Object.values(names)[0]
}

/**
 * Convert a maxmind City record into the frozen `GeoInfo` shape.
 * @param {object|null} record
 * @returns {object|null}
 */
export function cityRecordToGeo(record) {
  if (!record || typeof record !== 'object') return null
  const location = record.location && typeof record.location === 'object' ? record.location : {}
  const country = record.country && typeof record.country === 'object' ? record.country : {}
  const city = record.city && typeof record.city === 'object' ? record.city : {}
  const subdivision = Array.isArray(record.subdivisions) && record.subdivisions.length > 0 ? record.subdivisions[0] : null
  const geo = {}
  const countryName = englishName(country.names)
  if (countryName) geo.country = countryName
  if (typeof country.iso_code === 'string' && country.iso_code) geo.countryCode = country.iso_code.toUpperCase()
  if (subdivision) {
    const regionName = englishName(subdivision.names)
    if (regionName) geo.region = regionName
  }
  const cityName = englishName(city.names)
  if (cityName) geo.city = cityName
  if (typeof location.latitude === 'number' && typeof location.longitude === 'number') {
    geo.lat = round4(location.latitude)
    geo.lon = round4(location.longitude)
  }
  if (typeof location.accuracy_radius === 'number' && location.accuracy_radius > 0) {
    geo.accuracyKm = location.accuracy_radius
  }
  if (typeof location.time_zone === 'string' && location.time_zone) geo.timezone = location.time_zone
  return Object.keys(geo).length > 0 ? geo : null
}

/**
 * Convert a maxmind ASN record into the frozen `AsnInfo` shape.
 * @param {object|null} record
 * @returns {object|null}
 */
export function asnRecordToAsn(record) {
  if (!record || typeof record !== 'object') return null
  const asn = {}
  const number = record.autonomous_system_number
  if (Number.isFinite(number)) asn.asn = number
  const org = record.autonomous_system_organization
  if (typeof org === 'string' && org) asn.org = org
  if (typeof record.autonomous_system_country_code === 'string' && record.autonomous_system_country_code) {
    asn.countryCode = record.autonomous_system_country_code.toUpperCase()
  }
  return Object.keys(asn).length > 0 ? asn : null
}

function round4(value) {
  return Math.round(value * 10000) / 10000
}

/** Version of the IPv4/IPv6 literal (0 when invalid). */
export function ipVersion(ip) {
  if (typeof ip !== 'string') return 0
  return ip.includes(':') ? 6 : 4
}

/**
 * Pure lookup helper (also used by tests with mocked readers).
 * @param {string} ip
 * @param {{city?: {get(ip: string): object|null}|null, asn?: {get(ip: string): object|null}|null}} readers
 * @returns {{geo: object|null, asn: object|null}}
 */
export function lookupIp(ip, readers) {
  if (typeof ip !== 'string' || !ip) return { geo: null, asn: null }
  let cityRecord = null
  let asnRecord = null
  try {
    cityRecord = readers.city ? readers.city.get(ip) ?? null : null
  } catch {
    cityRecord = null
  }
  try {
    asnRecord = readers.asn ? readers.asn.get(ip) ?? null : null
  } catch {
    asnRecord = null
  }
  return { geo: cityRecordToGeo(cityRecord), asn: asnRecordToAsn(asnRecord) }
}

/**
 * Open an MMDB reader from an in-memory buffer (maxmind v5 removed `openSync`;
 * the underlying `mmdb-lib` Reader is synchronous, so this is the supported
 * synchronous path and avoids async plumbing throughout the build).
 * @param {Buffer} buffer
 * @returns {Reader}
 */
export function openReaderBuffer(buffer) {
  return new Reader(buffer)
}

/**
 * Normalize a maxmind metadata object into the subset we publish.
 * @param {object|undefined|null} metadata
 */
export function metadataFromReader(metadata) {
  const db = metadata ?? {}
  return {
    binaryFormatMajorVersion: db.binaryFormatMajorVersion,
    binaryFormatMinorVersion: db.binaryFormatMinorVersion,
    buildEpoch: db.buildEpoch,
    databaseType: db.databaseType,
    description: db.description,
    ipVersion: db.ipVersion,
    languages: db.languages,
    nodeCount: db.nodeCount,
    recordSize: db.recordSize,
    searchTreeSize: db.searchTreeSize,
  }
}

/**
 * Read MMDB file metadata (used by the updater/verify tooling).
 * @param {string} file
 */
export function readMmdbMetadata(file) {
  const reader = openReaderBuffer(fs.readFileSync(file))
  return metadataFromReader(reader.metadata)
}
