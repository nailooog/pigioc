#!/usr/bin/env node
/**
 * Build the committed seed dataset in `public/data/v1` from the curated fixture.
 *
 *   npm run data:seed
 *
 * The seed is deterministic: observations come from
 * `scripts/data/seed-observations.json` (real indicators frozen from
 * redistribution-compatible feeds, with attribution), the source catalog from
 * `scripts/data/seed-sources.json`, and geo/ASN enrichment from
 * `scripts/data/seed-geo.json` (frozen DB-IP Lite lookups, CC BY 4.0).
 *
 * That means CI can rebuild the seed without the 130 MiB geo databases and
 * compare it byte-for-byte with the committed artifacts.
 *
 * When refreshing the seed, run `npm run geo:update` first and regenerate the
 * fixture files (docs/DEPLOYMENT.md documents the procedure); the committed
 * `scripts/data/seed-geo.json` is produced from the live databases.
 */
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { BUILD_DEFAULTS, SEED_NOW, buildDataset, loadSeedFixtures } from './build.mjs'
import { argBool, argNumber, argString, createLogger, parseArgs } from '../lib/util.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..', '..')

export async function main(argv) {
  const args = parseArgs(argv, {
    values: ['out', 'now', 'max-indicators', 'log-level'],
    booleans: ['help'],
    aliases: { h: 'help', o: 'out', v: 'log-level' },
  })
  if (argBool(args, 'help')) {
    console.log(`Usage: npm run data:seed -- [options]

  --out <dir>           artifact directory (default public/data/v1)
  --now <iso>           override the fixed seed timestamp (testing only)
  --max-indicators <n>  override the seed cap (default ${BUILD_DEFAULTS.seedMaxIndicators})
  --log-level <level>   debug|info|warn|error|silent (default info)

The seed is written without release exports; full exports are produced by
\`npm run data:build\` in the sync workflow.`)
    return 0
  }
  const log = createLogger(argString(args, 'log-level', 'info'))
  const fixtures = await loadSeedFixtures()
  const nowArg = argString(args, 'now', SEED_NOW)
  const now = new Date(nowArg)
  if (!Number.isFinite(now.getTime())) throw new Error(`Invalid --now timestamp: ${nowArg}`)

  log.info('Building committed seed dataset from scripts/data/seed-* fixtures')
  log.info(
    `  observations: ${fixtures.observations.length}, sources: ${fixtures.sourcesCatalog.length}, ` +
      `frozen geo lookups: ${Object.keys(fixtures.precomputedGeo ?? {}).length}`,
  )
  const result = await buildDataset({
    preloaded: fixtures,
    outDir: path.resolve(argString(args, 'out', path.join(REPO_ROOT, 'public', 'data', 'v1'))),
    geoDir: path.resolve(REPO_ROOT, '.geo-cache'),
    now,
    seed: true,
    maxIndicators: argNumber(args, 'max-indicators', BUILD_DEFAULTS.seedMaxIndicators),
    includeExpired: true,
    includeWhitelisted: false,
    noExports: true,
    log,
  })

  const { meta } = result
  log.info('')
  log.info(`Seed build complete — build ${meta.buildId} (${meta.generatedAt})`)
  log.info(`  indicators: ${meta.counts.indicators} (${meta.counts.active} active)`)
  log.info(`  types: ${JSON.stringify(meta.counts.byType)}`)
  log.info(`  categories: ${Object.keys(meta.counts.byCategory).length}, countries: ${Object.keys(meta.counts.byCountry).length}`)
  log.info(`  geo: ${meta.geo.attribution} (${meta.geo.license})`)
  log.info('  verify with: npm run data:verify -- --seed')
  return 0
}

const isEntryPoint = (() => {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
})()

if (isEntryPoint) {
  main(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code
    })
    .catch((error) => {
      console.error(`[error] data:seed failed: ${error.message}`)
      if (process.env.DEBUG) console.error(error.stack)
      process.exitCode = 1
    })
}
