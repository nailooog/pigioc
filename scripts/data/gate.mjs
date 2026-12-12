#!/usr/bin/env node
/**
 * Release regression gate.
 *
 * Compares the freshly built dataset with the previously published release and
 * aborts when the sync workflow would publish a degraded dataset:
 *
 *  - indicator count drop greater than `--max-drop` (default 20 %)
 *  - any published indicator sourced from a redistribution-disabled source
 *  - published sources missing licence/attribution metadata
 *  - (warn only) large growth, empty types that previously had data
 *
 *   node scripts/data/gate.mjs --current public/data/v1/meta.json \
 *     --previous .gate/manifest.json
 *
 * The previous snapshot can be an exports `manifest.json` (has counts.indicators)
 * or a `meta.json` (has counts.indicators/byType). Exits 1 when the gate fails.
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { argBool, argNumber, argString, createLogger, parseArgs } from '../lib/util.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..', '..')

export const GATE_DEFAULTS = {
  maxDrop: 0.2,
  maxGrowth: 5,
  minIndicators: 1,
}

/** Extract an indicator-count snapshot from a manifest.json or meta.json. */
export function readSnapshot(data) {
  if (!data || typeof data !== 'object') return null
  const counts = data.counts ?? null
  if (!counts || !Number.isFinite(counts.indicators)) return null
  return {
    indicators: counts.indicators,
    active: Number.isFinite(counts.active) ? counts.active : null,
    byType: counts.byType && typeof counts.byType === 'object' ? counts.byType : null,
    buildId: data.buildId ?? null,
    generatedAt: data.generatedAt ?? null,
  }
}

/**
 * Pure count comparison used by the workflow gate and unit tests.
 * @returns {{ok: boolean, failures: string[], warnings: string[], drop: number, growth: number}}
 */
export function compareSnapshot(current, previous, options = {}) {
  const maxDrop = options.maxDrop ?? GATE_DEFAULTS.maxDrop
  const maxGrowth = options.maxGrowth ?? GATE_DEFAULTS.maxGrowth
  const minIndicators = options.minIndicators ?? GATE_DEFAULTS.minIndicators
  const failures = []
  const warnings = []

  if (!current || !Number.isFinite(current.indicators)) {
    return { ok: false, failures: ['current dataset has no indicator count'], warnings, drop: 0, growth: 0 }
  }
  if (current.indicators < minIndicators) {
    failures.push(`current dataset has only ${current.indicators} indicators (minimum ${minIndicators})`)
  }
  if (!previous || !Number.isFinite(previous.indicators) || previous.indicators === 0) {
    return { ok: failures.length === 0, failures, warnings, drop: 0, growth: 0 }
  }

  const drop = (previous.indicators - current.indicators) / previous.indicators
  const growth = (current.indicators - previous.indicators) / previous.indicators
  if (drop > maxDrop) {
    failures.push(
      `indicator count dropped ${(drop * 100).toFixed(1)}% ` +
        `(${previous.indicators} -> ${current.indicators}); limit is ${(maxDrop * 100).toFixed(0)}%`,
    )
  }
  if (growth > maxGrowth) {
    warnings.push(
      `indicator count grew ${(growth * 100).toFixed(1)}% ` +
        `(${previous.indicators} -> ${current.indicators}); verify the new sources are expected`,
    )
  }
  if (previous.byType && current.byType) {
    for (const [type, previousCount] of Object.entries(previous.byType)) {
      if (!previousCount) continue
      const currentCount = current.byType[type] ?? 0
      if (currentCount === 0) {
        failures.push(`indicator type "${type}" disappeared (${previousCount} -> 0)`)
      } else if (currentCount < previousCount * (1 - maxDrop)) {
        warnings.push(
          `indicator type "${type}" shrank ${(100 - (currentCount / previousCount) * 100).toFixed(1)}% ` +
            `(${previousCount} -> ${currentCount})`,
        )
      }
    }
  }
  return { ok: failures.length === 0, failures, warnings, drop, growth }
}

/**
 * Redistribution/licence checks against a built meta.json.
 * @returns {{ok: boolean, failures: string[], warnings: string[]}}
 */
export function checkRedistribution(meta) {
  const failures = []
  const warnings = []
  if (!meta || !Array.isArray(meta.sources)) {
    return { ok: false, failures: ['meta.json has no source catalog'], warnings }
  }
  for (const source of meta.sources) {
    if (!source || typeof source.id !== 'string') {
      failures.push('source catalog contains an entry without an id')
      continue
    }
    if ((source.indicators ?? 0) > 0 && source.redistribute !== true) {
      failures.push(`source "${source.id}" published ${source.indicators} indicator(s) without redistribution permission`)
    }
    if (source.redistribute === true && (source.indicators ?? 0) > 0 && !source.license) {
      failures.push(`source "${source.id}" published indicators without licence metadata`)
    }
    if (source.redistribute === true && (source.indicators ?? 0) > 0 && !source.attribution) {
      warnings.push(`source "${source.id}" has no attribution text`)
    }
    if (source.excluded === true && (source.indicators ?? 0) > 0) {
      failures.push(`source "${source.id}" is marked redistribution-excluded but reports published indicators`)
    }
  }
  if (!meta.geo || !String(meta.geo.attribution ?? '').includes('DB-IP')) {
    failures.push('meta.geo is missing the DB-IP attribution')
  }
  if (!Array.isArray(meta.attribution) || !meta.attribution.some((line) => String(line).includes('DB-IP'))) {
    failures.push('meta.attribution is missing the DB-IP attribution')
  }
  return { ok: failures.length === 0, failures, warnings }
}

async function readJson(file) {
  return JSON.parse(await fs.readFile(file, 'utf8'))
}

export async function evaluateGate({ currentPath, previousPath, maxDrop, maxGrowth, minIndicators, log }) {
  const currentRaw = await readJson(currentPath)
  const current = readSnapshot(currentRaw)
  let previous = null
  if (previousPath) {
    try {
      previous = readSnapshot(await readJson(previousPath))
    } catch (error) {
      log.warn(`cannot read previous snapshot ${previousPath}: ${error.message}`)
    }
  }
  const comparison = compareSnapshot(current, previous, { maxDrop, maxGrowth, minIndicators })
  const redistribution = checkRedistribution(currentRaw)
  const failures = [...comparison.failures, ...redistribution.failures]
  const warnings = [...comparison.warnings, ...redistribution.warnings]
  return {
    ok: failures.length === 0,
    failures,
    warnings,
    current,
    previous,
    drop: comparison.drop,
    growth: comparison.growth,
  }
}

export async function main(argv) {
  const args = parseArgs(argv, {
    values: ['current', 'previous', 'max-drop', 'max-growth', 'min-indicators', 'log-level'],
    booleans: ['json', 'help'],
    aliases: { h: 'help', v: 'log-level' },
  })
  if (argBool(args, 'help')) {
    console.log(`Usage: node scripts/data/gate.mjs --current <meta.json> [--previous <manifest.json|meta.json>]

  --max-drop <fraction>   maximum allowed indicator count drop (default 0.2 = 20%)
  --max-growth <fraction> warn when the dataset grows faster (default 5)
  --min-indicators <n>    fail below this count (default 1)
  --json                  print the gate result as JSON`)
    return 0
  }
  const log = createLogger(argString(args, 'log-level', 'info'))
  const currentPath = path.resolve(argString(args, 'current', path.join(REPO_ROOT, 'public', 'data', 'v1', 'meta.json')))
  const previousArg = argString(args, 'previous', null)
  const previousPath = previousArg ? path.resolve(previousArg) : null
  const result = await evaluateGate({
    currentPath,
    previousPath,
    maxDrop: argNumber(args, 'max-drop', GATE_DEFAULTS.maxDrop),
    maxGrowth: argNumber(args, 'max-growth', GATE_DEFAULTS.maxGrowth),
    minIndicators: argNumber(args, 'min-indicators', GATE_DEFAULTS.minIndicators),
    log,
  })
  if (argBool(args, 'json')) {
    console.log(JSON.stringify(result, null, 2))
  } else {
    log.info(`Regression gate: current ${result.current?.indicators ?? '?'} indicators, previous ${result.previous?.indicators ?? 'n/a'}`)
    for (const warning of result.warnings) log.warn(warning)
    for (const failure of result.failures) log.error(failure)
    log.info(result.ok ? 'GATE PASSED' : 'GATE FAILED — refusing to publish this dataset')
  }
  return result.ok ? 0 : 1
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
      console.error(`[error] gate failed: ${error.message}`)
      process.exitCode = 1
    })
}
