/**
 * Release export orchestration: writes every gzip asset plus `manifest.json`
 * with per-file checksums, counts, licenses and attribution.
 *
 * Outputs (under `--exports`, default `.export-output/`):
 *   all.jsonl.gz, ip.jsonl.gz, domain.jsonl.gz, all.csv.gz,
 *   stix-bundle.json.gz, misp-event.json.gz, manifest.json
 */
import path from 'node:path'
import { sha256File, fileSize, writeJsonAtomic, ensureDir } from '../util.mjs'
import { writeCsv, writeJsonl } from './tabular.mjs'
import { writeStixBundle } from './stix.mjs'
import { writeMispEvent } from './misp.mjs'

/** GitHub release the workflows publish exports to. */
export const RELEASE_TAG = 'ioc-data'
export const RELEASE_URL_BASE = `https://github.com/nailooog/pigioc/releases/download/${RELEASE_TAG}`

/** Static descriptions for the export manifest / meta.dumps. */
const FILE_TITLES = {
  'all.jsonl.gz': 'All indicators (JSON Lines, gzip)',
  'ip.jsonl.gz': 'IPv4 + IPv6 indicators (JSON Lines, gzip)',
  'domain.jsonl.gz': 'Domain indicators (JSON Lines, gzip)',
  'all.csv.gz': 'All indicators (CSV, gzip)',
  'stix-bundle.json.gz': 'STIX 2.1 bundle (gzip)',
  'misp-event.json.gz': 'MISP 2.4 event (gzip)',
}

function attributionList(geoInfo, sources) {
  const list = []
  if (geoInfo?.attribution) list.push(geoInfo.attribution)
  const seen = new Set(list)
  for (const source of sources ?? []) {
    if (source.redistribute !== true) continue
    if (!source.attribution || seen.has(source.attribution)) continue
    seen.add(source.attribution)
    list.push(source.attribution)
  }
  return list
}

/**
 * Write all exports.
 *
 * @param {object[]} indicators published indicators (active, possibly expired)
 * @param {{
 *   outDir: string,
 *   generatedAt: string,
 *   buildId: string,
 *   geoInfo: object,
 *   license: {name: string, url: string},
 *   sources: object[],
 *   log?: object,
 * }} options
 * @returns {Promise<object>} export manifest
 */
export async function writeExports(indicators, options) {
  const { outDir, generatedAt, buildId } = options
  const log = options.log ?? { info: () => {}, warn: () => {} }
  await ensureDir(outDir)

  const sorted = indicators
  const ips = sorted.filter((indicator) => indicator.type === 'ipv4' || indicator.type === 'ipv6')
  const domains = sorted.filter((indicator) => indicator.type === 'domain')

  const written = []
  const record = async (file, format, fn) => {
    const target = path.join(outDir, file)
    const result = await fn(target)
    written.push({
      path: file,
      title: FILE_TITLES[file] ?? file,
      format,
      bytes: await fileSize(target),
      sha256: await sha256File(target),
      records: result?.count ?? result?.objects ?? undefined,
    })
    log.info(`  exports/${file} (${written[written.length - 1].bytes} bytes)`)
    return result
  }

  await record('all.jsonl.gz', 'jsonl', (target) => writeJsonl(target, sorted))
  await record('ip.jsonl.gz', 'jsonl', (target) => writeJsonl(target, ips))
  await record('domain.jsonl.gz', 'jsonl', (target) => writeJsonl(target, domains))
  await record('all.csv.gz', 'csv', (target) => writeCsv(target, sorted))
  await record('stix-bundle.json.gz', 'stix2.1', (target) =>
    writeStixBundle(target, sorted, { generatedAt, buildId, attribution: options.geoInfo?.attribution }),
  )
  await record('misp-event.json.gz', 'misp-2.4', (target) =>
    writeMispEvent(target, sorted, { generatedAt, buildId, attribution: options.geoInfo?.attribution }),
  )

  const countsByType = {}
  for (const indicator of sorted) countsByType[indicator.type] = (countsByType[indicator.type] ?? 0) + 1

  const manifest = {
    schema: 1,
    generatedAt,
    buildId,
    tag: RELEASE_TAG,
    counts: {
      indicators: sorted.length,
      byType: countsByType,
    },
    files: written,
    license: options.license,
    geo: options.geoInfo,
    sources: (options.sources ?? [])
      .filter((source) => source.redistribute !== false)
      .map((source) => ({
        id: source.id,
        name: source.name,
        license: source.license ?? null,
        licenseUrl: source.licenseUrl ?? null,
        attribution: source.attribution ?? null,
      })),
    attribution: attributionList(options.geoInfo, options.sources),
  }
  await writeJsonAtomic(path.join(outDir, 'manifest.json'), manifest, 2)
  return manifest
}
