#!/usr/bin/env node
/**
 * Merge the curated research overlay (`data/curated/`) into a crawl output
 * directory, so the normal build/verify/publish pipeline treats these
 * historical, cited indicators exactly like every other observation.
 *
 * The merge is idempotent: re-running removes previous curated rows first.
 *
 * Usage: node scripts/data/apply-curated.mjs [--in .crawl-output] [--curated data/curated]
 */
import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import process from 'node:process'

const DEFAULT_INPUT = '.crawl-output'
const DEFAULT_CURATED = 'data/curated'

function parseArgs(argv) {
  const options = { input: DEFAULT_INPUT, curated: DEFAULT_CURATED }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    const next = () => {
      const value = argv[index + 1]
      if (value === undefined) throw new Error(`${arg} requires a value`)
      index += 1
      return value
    }
    switch (arg) {
      case '--in':
        options.input = next()
        break
      case '--curated':
        options.curated = next()
        break
      case '--help':
        console.log('Usage: node scripts/data/apply-curated.mjs [--in .crawl-output] [--curated data/curated]')
        process.exit(0)
        break
      default:
        throw new Error(`unknown option: ${arg}`)
    }
  }
  return options
}

async function readJson(file) {
  return JSON.parse(await readFile(file, 'utf8'))
}

function validateCurated(sources, observations) {
  if (!Array.isArray(sources) || sources.length === 0) throw new Error('curated sources.json must be a non-empty array')
  if (!Array.isArray(observations) || observations.length === 0) throw new Error('curated observations.json must be a non-empty array')
  const ids = new Set(sources.map((source) => source.id))
  for (const source of sources) {
    if (typeof source.id !== 'string' || source.id.length === 0) throw new Error('every curated source needs an id')
    if (source.redistribute !== true) throw new Error(`curated source ${source.id} must set redistribute: true`)
    if (typeof source.license !== 'string' || source.license.length === 0) throw new Error(`curated source ${source.id} needs a license`)
    if (typeof source.attribution !== 'string' || source.attribution.length === 0) throw new Error(`curated source ${source.id} needs an attribution`)
  }
  for (const observation of observations) {
    if (!ids.has(observation.sourceId)) throw new Error(`curated observation references unknown source ${observation.sourceId}`)
    if (typeof observation.value !== 'string' || observation.value.length === 0) throw new Error('curated observation needs a value')
    if (typeof observation.observedAt !== 'string') throw new Error(`curated observation ${observation.value} needs observedAt`)
  }
}

/** Merge curated records into the crawl contract files (idempotent). */
export async function applyCurated({ input, curated }) {
  const rawPath = path.join(input, 'raw.ndjson')
  const runPath = path.join(input, 'run.json')
  const sourcesPath = path.join(input, 'sources.json')
  const curatedSources = await readJson(path.join(curated, 'sources.json'))
  const curatedObservations = await readJson(path.join(curated, 'observations.json'))
  validateCurated(curatedSources, curatedObservations)
  const curatedIds = new Set(curatedSources.map((source) => source.id))

  const rawText = await readFile(rawPath, 'utf8')
  const priorLines = rawText.split('\n').filter((line) => line.trim().length > 0)
  const keptLines = []
  let removedRecords = 0
  for (const line of priorLines) {
    let parsed
    try {
      parsed = JSON.parse(line)
    } catch {
      throw new Error('raw.ndjson contains a malformed line; refusing to merge curated data')
    }
    if (parsed && curatedIds.has(parsed.sourceId)) {
      removedRecords += 1
      continue
    }
    keptLines.push(line)
  }

  const run = await readJson(runPath)
  const sources = await readJson(sourcesPath)
  if (!Array.isArray(run.sources)) throw new Error('run.json has no sources array')
  if (!Array.isArray(sources)) throw new Error('sources.json must be an array')
  const keptRunSources = run.sources.filter((source) => !curatedIds.has(source.id))
  const keptCatalog = sources.filter((source) => !curatedIds.has(source.id))

  const now = new Date().toISOString()
  const countsBySource = new Map()
  for (const observation of curatedObservations) {
    countsBySource.set(observation.sourceId, (countsBySource.get(observation.sourceId) ?? 0) + 1)
    keptLines.push(JSON.stringify(observation))
  }

  const runSources = curatedSources.map((source) => ({
    id: source.id,
    name: source.name,
    category: source.category,
    status: 'ok',
    startedAt: now,
    finishedAt: now,
    records: countsBySource.get(source.id) ?? 0,
    requests: 0,
    bytes: 0,
  }))
  const catalogEntries = curatedSources.map((source) => ({
    ...source,
    format: source.format ?? 'curated',
    status: 'ok',
    enabled: true,
    indicators: countsBySource.get(source.id) ?? 0,
  }))

  const allRunSources = [...keptRunSources, ...runSources]
  const totalRecords = keptLines.length
  const sourcesOk = allRunSources.filter((source) => source.status === 'ok').length
  const sourcesFailed = allRunSources.filter((source) => source.status === 'failed').length
  const sourcesDegraded = allRunSources.filter((source) => source.status === 'degraded').length
  const result = {
    ...run,
    sources: allRunSources,
    totals: {
      ...run.totals,
      records: totalRecords,
      sourcesOk,
      sourcesFailed,
      sourcesDegraded,
    },
  }

  await writeFile(rawPath, keptLines.join('\n') + '\n')
  await writeFile(sourcesPath, JSON.stringify([...keptCatalog, ...catalogEntries], null, 2) + '\n')
  await writeFile(runPath, JSON.stringify(result, null, 2) + '\n')

  return {
    added: curatedObservations.length,
    removed: removedRecords,
    sources: curatedSources.length,
    totalRecords,
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2))
  const input = path.resolve(options.input)
  const curated = path.resolve(options.curated)
  const result = await applyCurated({ input, curated })
  console.log(
    `curated overlay: +${result.added} records from ${result.sources} source(s)` +
      (result.removed ? ` (replaced ${result.removed} previous curated rows)` : '') +
      ` · crawl total ${result.totalRecords}`,
  )
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    await main()
  } catch (error) {
    console.error(`apply-curated: ${error instanceof Error ? error.message : String(error)}`)
    process.exitCode = 1
  }
}
