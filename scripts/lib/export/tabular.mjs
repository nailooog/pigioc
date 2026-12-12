/**
 * JSONL / CSV exports for release assets.
 */
import { csvJsonArray, csvRow, jsonLine, openGzipWriter } from './writer.mjs'

/** Header of `all.csv.gz` (stable column order documented in docs/API.md). */
export const CSV_COLUMNS = [
  'value',
  'defanged',
  'type',
  'categories',
  'severity',
  'confidence',
  'quality',
  'status',
  'observations',
  'firstSeen',
  'lastSeen',
  'sources',
  'sourceIds',
  'family',
  'cves',
  'country',
  'countryCode',
  'region',
  'city',
  'lat',
  'lon',
  'asn',
  'asnOrg',
  'related',
]

function csvCells(indicator) {
  return [
    indicator.value,
    indicator.defanged,
    indicator.type,
    csvJsonArray(indicator.categories),
    indicator.severity,
    indicator.confidence,
    indicator.quality,
    indicator.status,
    indicator.observations,
    indicator.firstSeen,
    indicator.lastSeen,
    csvJsonArray(indicator.sources?.map((source) => source.name ?? source.id)),
    csvJsonArray(indicator.sources?.map((source) => source.id)),
    indicator.family,
    csvJsonArray(indicator.cves ?? []),
    indicator.geo?.country,
    indicator.geo?.countryCode,
    indicator.geo?.region,
    indicator.geo?.city,
    indicator.geo?.lat,
    indicator.geo?.lon,
    indicator.asn?.asn,
    indicator.asn?.org,
    csvJsonArray(indicator.related ?? []),
  ]
}

/**
 * Write one JSONL gzip file.
 * @param {string} file
 * @param {object[]} indicators
 */
export async function writeJsonl(file, indicators) {
  const writer = await openGzipWriter(file)
  let count = 0
  for (const indicator of indicators) {
    await writer.write(jsonLine(indicator))
    count += 1
  }
  await writer.close()
  return { count }
}

/**
 * Write the CSV gzip file.
 * @param {string} file
 * @param {object[]} indicators
 */
export async function writeCsv(file, indicators) {
  const writer = await openGzipWriter(file)
  await writer.write(csvRow(CSV_COLUMNS))
  let count = 0
  for (const indicator of indicators) {
    await writer.write(csvRow(csvCells(indicator)))
    count += 1
  }
  await writer.close()
  return { count }
}
