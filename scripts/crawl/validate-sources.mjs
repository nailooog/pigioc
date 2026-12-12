#!/usr/bin/env node
/**
 * Source catalog validator — `npm run sources:validate`.
 *
 * Loads every YAML file under `sources/` and validates it against
 * `sources/SCHEMA.md`: required fields, unique ids, known formats/categories,
 * https URLs, per-format option shapes, licence/redistribution policy,
 * attribution requirements, credential configuration and policy rules (e.g. no
 * direct mp.weixin.qq.com scraping).
 *
 * Exits non-zero when any file has an error. Warnings are reported but do not
 * fail the run.
 *
 * Flags:
 *   --root <dir>   catalog root (default: sources)
 *   --json         machine-readable report on stdout
 *   --quiet        only print errors and the summary
 *   --help
 */

import path from 'node:path'
import process from 'node:process'
import { CATEGORIES, FORMATS, loadSources } from '../lib/source-config.mjs'

export const USAGE = `Pig IOC source catalog validator

Usage:
  npm run sources:validate -- [options]
  node scripts/crawl/validate-sources.mjs [options]

Options:
  --root <dir>   catalog root directory (default: sources)
  --json         print a machine-readable JSON report to stdout
  --quiet        only print the errors and summary
  --help         show this help

Exit codes: 0 catalog valid (warnings allowed), 1 validation errors.
`

const COLUMN_MAX = 52

function truncate(value, max = COLUMN_MAX) {
  const text = String(value ?? '')
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

function pad(value, width) {
  return String(value ?? '').padEnd(width)
}

/** Render the catalog table as plain text lines. */
export function renderTable(entries) {
  const header = ['FILE', 'ID', 'CATEGORY', 'FORMAT', 'EN', 'RED', 'LICENSE', 'PROBLEMS']
  const rows = entries.map((entry) => {
    const source = entry.source
    return [
      truncate(entry.relPath, 46),
      source?.id ?? '-',
      source?.category ?? '-',
      source?.format ?? '-',
      source ? (source.enabled ? 'yes' : 'no') : '-',
      source ? (source.redistribute ? 'yes' : 'no') : '-',
      truncate(source?.license?.name ?? '-', 26),
      entry.errors.length > 0 ? `ERROR (${entry.errors.length})` : entry.warnings.length > 0 ? `warn (${entry.warnings.length})` : 'ok',
    ]
  })
  const widths = header.map((title, index) =>
    Math.min(46, Math.max(title.length, ...rows.map((row) => String(row[index] ?? '').length))),
  )
  const lines = []
  lines.push(header.map((title, index) => pad(title, widths[index])).join('  ').trimEnd())
  lines.push(widths.map((width) => '-'.repeat(width)).join('  ').trimEnd())
  for (const row of rows) lines.push(row.map((cell, index) => pad(truncate(cell, widths[index]), widths[index])).join('  ').trimEnd())
  return lines
}

/** Summarise counts by category/format/state. */
export function renderSummary(sources) {
  const byCategory = Object.fromEntries(CATEGORIES.map((category) => [category, 0]))
  const byFormat = Object.fromEntries(FORMATS.map((format) => [format, 0]))
  let enabled = 0
  let redistribute = 0
  for (const source of sources) {
    if (byCategory[source.category] !== undefined) byCategory[source.category] += 1
    if (byFormat[source.format] !== undefined) byFormat[source.format] += 1
    if (source.enabled !== false) enabled += 1
    if (source.redistribute === true) redistribute += 1
  }
  const parts = [
    `sources: ${sources.length} total, ${enabled} enabled, ${sources.length - enabled} disabled, ${redistribute} redistributable`,
    `categories: ${Object.entries(byCategory).filter(([, count]) => count > 0).map(([category, count]) => `${category}=${count}`).join(', ')}`,
    `formats: ${Object.entries(byFormat).filter(([, count]) => count > 0).map(([format, count]) => `${format}=${count}`).join(', ')}`,
  ]
  return parts
}

/**
 * @param {string[]} argv
 * @param {object} [deps]
 * @returns {Promise<number>} exit code
 */
export async function main(argv = [], deps = {}) {
  const cwd = deps.cwd ?? process.cwd()
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const writeOut = (text) => stdout.write(text)
  const writeErr = (text) => stderr.write(text)

  let rootDir = path.resolve(cwd, 'sources')
  let json = false
  let quiet = false
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === '--help' || arg === '-h') {
      writeOut(USAGE)
      return 0
    }
    if (arg === '--json') {
      json = true
      continue
    }
    if (arg === '--quiet') {
      quiet = true
      continue
    }
    if (arg === '--root') {
      index += 1
      if (!argv[index]) {
        writeErr('error: --root requires a directory\n')
        return 1
      }
      rootDir = path.resolve(cwd, argv[index])
      continue
    }
    writeErr(`error: unknown argument "${arg}"\n\n${USAGE}`)
    return 1
  }

  const loaded = await loadSources({ rootDir })
  const { sources, entries, errors, warnings } = loaded

  if (json) {
    writeOut(
      JSON.stringify(
        {
          root: rootDir,
          sources,
          entries: entries.map((entry) => ({
            file: entry.relPath,
            id: entry.source?.id ?? null,
            errors: entry.errors,
            warnings: entry.warnings,
          })),
          errors,
          warnings,
          summary: {
            total: sources.length,
            files: entries.length,
            enabled: sources.filter((source) => source.enabled !== false).length,
            redistribute: sources.filter((source) => source.redistribute === true).length,
            errors: errors.length,
            warnings: warnings.length,
          },
        },
        null,
        2,
      ) + '\n',
    )
    return errors.length > 0 ? 1 : 0
  }

  writeOut('Pig IOC source catalog validation\n\n')
  if (entries.length === 0) {
    writeErr(`error: no source YAML files found under ${rootDir}\n`)
    return 1
  }
  if (!quiet) {
    for (const line of renderTable(entries)) writeOut(`${line}\n`)
    writeOut('\n')
  }

  if (warnings.length > 0) {
    writeOut(`warnings (${warnings.length}):\n`)
    for (const warning of warnings) writeOut(`  ! ${warning}\n`)
    writeOut('\n')
  }
  if (errors.length > 0) {
    writeOut(`errors (${errors.length}):\n`)
    for (const error of errors) writeOut(`  x ${error}\n`)
    writeOut('\n')
  }

  for (const line of renderSummary(sources)) writeOut(`${line}\n`)
  writeOut(
    errors.length > 0
      ? `\nFAILED: ${errors.length} error(s) across ${entries.filter((entry) => entry.errors.length > 0).length} file(s)\n`
      : `\nOK: ${entries.length} source files validated${warnings.length > 0 ? ` with ${warnings.length} warning(s)` : ''}\n`,
  )
  return errors.length > 0 ? 1 : 0
}

const isMain =
  typeof process !== 'undefined' &&
  Boolean(process.argv?.[1]) &&
  path.resolve(process.argv[1]) === new URL(import.meta.url).pathname

if (isMain) {
  main(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code
    })
    .catch((error) => {
      process.stderr.write(`fatal: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`)
      process.exitCode = 1
    })
}
