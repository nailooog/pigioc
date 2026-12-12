#!/usr/bin/env node
/**
 * Source-health gate for scheduled Pig IOC collection.
 *
 * `--strict` makes the crawler fail on any single source error, which is too
 * brittle for production (one flaky external site would freeze publishing).
 * This gate is the release decision instead:
 *
 *   - a handful of failed sources is tolerated and reported,
 *   - mass failure or a large failure ratio blocks the dataset,
 *   - failures among redistribution-enabled sources are limited proportionally,
 *   - an empty/degenerate crawl is always blocked.
 *
 * Skipped sources (missing credentials) are allowed by design.
 *
 * Usage:
 *   node scripts/crawl/gate-sources.mjs [--dir .crawl-output]
 *     [--max-failures 5] [--max-failure-ratio 0.2]
 *     [--max-redistribute-failures 2] [--max-degraded-ratio 0.5] [--min-records 50]
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

function parseArgs(argv) {
  const options = {
    dir: '.crawl-output',
    maxFailures: 5,
    maxFailureRatio: 0.2,
    maxRedistributeFailures: 2,
    maxDegradedRatio: 0.5,
    minRecords: 50,
    quiet: false,
  }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    const next = () => {
      const value = argv[index + 1]
      if (value === undefined) throw new Error(`${arg} requires a value`)
      index += 1
      return value
    }
    switch (arg) {
      case '--dir':
        options.dir = next()
        break
      case '--max-failures':
        options.maxFailures = Number(next())
        break
      case '--max-failure-ratio':
        options.maxFailureRatio = Number(next())
        break
      case '--max-redistribute-failures':
        options.maxRedistributeFailures = Number(next())
        break
      case '--max-degraded-ratio':
        options.maxDegradedRatio = Number(next())
        break
      case '--min-records':
        options.minRecords = Number(next())
        break
      case '--quiet':
        options.quiet = true
        break
      case '--help':
        console.log(
          'Usage: node scripts/crawl/gate-sources.mjs [--dir .crawl-output] [--max-failures N] ' +
            '[--max-failure-ratio 0.2] [--max-redistribute-failures N] [--max-degraded-ratio 0.5] [--min-records N]',
        )
        process.exit(0)
        break
      default:
        throw new Error(`unknown option: ${arg}`)
    }
  }
  return options
}

/** Join run health with the source catalogue for redistribution policy. */
export function evaluateSourceHealth(run, catalog, options) {
  const directory = options.dir
  const sources = Array.isArray(run?.sources) ? run.sources : []
  const attempted = sources.filter((source) => source.status !== 'disabled' && source.status !== 'skipped')
  const failed = attempted.filter((source) => source.status === 'failed')
  const degraded = attempted.filter((source) => source.status === 'degraded')
  const catalogById = new Map((catalog ?? []).map((source) => [source.id, source]))
  const redistributionFailures = failed.filter((source) => catalogById.get(source.id)?.redistribute === true)
  const ratio = attempted.length > 0 ? failed.length / attempted.length : 1
  const records = Number(run?.totals?.records ?? 0)
  const errors = []
  const warnings = []

  if (!run || typeof run !== 'object' || sources.length === 0) {
    errors.push(`${directory}: run.json has no source health data`)
  }
  if (records < options.minRecords) {
    errors.push(`${directory}: only ${records} records collected (minimum ${options.minRecords})`)
  }
  if (failed.length > options.maxFailures) {
    errors.push(`${failed.length} sources failed (maximum ${options.maxFailures})`)
  }
  if (ratio > options.maxFailureRatio) {
    errors.push(`source failure ratio ${(ratio * 100).toFixed(1)}% above ${(options.maxFailureRatio * 100).toFixed(1)}%`)
  }
  if (redistributionFailures.length > options.maxRedistributeFailures) {
    errors.push(
      `${redistributionFailures.length} redistribution-enabled sources failed ` +
        `(maximum ${options.maxRedistributeFailures}): ${redistributionFailures.map((source) => source.id).join(', ')}`,
    )
  }
  const degradedRatio = attempted.length > 0 ? degraded.length / attempted.length : 0
  if (degradedRatio > options.maxDegradedRatio) {
    errors.push(
      `degraded source ratio ${(degradedRatio * 100).toFixed(1)}% above ${(options.maxDegradedRatio * 100).toFixed(1)}% ` +
        `(${degraded.length}/${attempted.length}; stale-cache fallbacks count as degraded)`,
    )
  }
  if (run?.degraded && degraded.length > 0) {
    warnings.push(`${degraded.length} source(s) used cached/stale fallback: ${degraded.map((source) => source.id).join(', ')}`)
  }
  if (failed.length > 0) {
    warnings.push(`failed sources: ${failed.map((source) => source.id).join(', ')}`)
  }
  return {
    ok: errors.length === 0,
    records,
    attempted: attempted.length,
    failed: failed.length,
    degraded: degraded.length,
    degradedRatio,
    redistributionFailures: redistributionFailures.map((source) => source.id),
    ratio,
    errors,
    warnings,
  }
}

function main() {
  const options = parseArgs(process.argv.slice(2))
  const directory = resolve(options.dir)
  const run = JSON.parse(readFileSync(join(directory, 'run.json'), 'utf8'))
  let catalog = []
  try {
    const raw = JSON.parse(readFileSync(join(directory, 'sources.json'), 'utf8'))
    catalog = Array.isArray(raw) ? raw : (raw.sources ?? [])
  } catch {
    /* catalogue is optional; policy checks degrade to counts only */
  }
  const result = evaluateSourceHealth(run, catalog, { ...options, dir: directory })
  if (!options.quiet) {
    console.log(
      `source health: ${result.attempted} attempted · ${result.failed} failed · ${result.degraded} degraded · ` +
        `${result.records} records · failure ratio ${(result.ratio * 100).toFixed(1)}%`,
    )
    for (const warning of result.warnings) console.log(`warning: ${warning}`)
    for (const error of result.errors) console.error(`error: ${error}`)
  }
  if (!result.ok) {
    console.error('Source health gate FAILED: refusing to publish a degraded intelligence dataset.')
    process.exitCode = 1
  } else if (!options.quiet) {
    console.log('Source health gate passed.')
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    main()
  } catch (error) {
    console.error(`source-gate: ${error instanceof Error ? error.message : String(error)}`)
    process.exitCode = 1
  }
}
