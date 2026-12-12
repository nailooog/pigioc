#!/usr/bin/env node
/**
 * Validate every locale file against the English source of truth.
 *
 * Checks
 *  - every expected locale file exists and is valid JSON without duplicate keys
 *  - `_meta` carries a name and a known direction
 *  - exact key parity with `en.json`
 *  - interpolation placeholders ({name}, {count}, …) match en.json
 *  - reports unused English keys and stale locale files as warnings
 *
 * Exits non-zero on any error. Run with: npm run i18n:check
 */
import { readFile, readdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))
const LOCALES_DIR = join(HERE, '..', '..', 'src', 'i18n', 'locales')
const SOURCE = 'en.json'
/** Additional locales shipped with the app; add a bundle and list it here. */
const LOCALES = ['zh-CN']
const PLACEHOLDER = /\{([a-zA-Z][a-zA-Z0-9_]*)\}/g
const KEY_LINE = /^\s*"([^"]+)"\s*:/gm

const errors = []
const warnings = []

function fail(locale, message) {
  errors.push({ locale, message })
}

function placeholders(value) {
  const found = new Set()
  let match
  while ((match = PLACEHOLDER.exec(value)) !== null) found.add(match[1])
  return found
}

function sameSet(a, b) {
  if (a.size !== b.size) return false
  for (const value of a) if (!b.has(value)) return false
  return true
}

function duplicateKeys(raw) {
  const seen = new Set()
  const duplicates = new Set()
  for (const match of raw.matchAll(KEY_LINE)) {
    const key = match[1]
    if (seen.has(key)) duplicates.add(key)
    else seen.add(key)
  }
  return [...duplicates]
}

async function loadSource() {
  const raw = await readFile(join(LOCALES_DIR, SOURCE), 'utf8')
  const data = JSON.parse(raw)
  const keys = Object.keys(data).filter((key) => key !== '_meta')
  return { keys, data, keySet: new Set(keys) }
}

/** Collect every quoted string in src/ so unused keys can be flagged. */
async function collectSourceText() {
  const root = join(HERE, '..', '..', 'src')
  const fragments = []
  async function walk(directory) {
    const entries = await readdir(directory, { withFileTypes: true })
    for (const entry of entries) {
      const path = join(directory, entry.name)
      if (entry.isDirectory()) {
        await walk(path)
        continue
      }
      if (!/\.(ts|tsx)$/.test(entry.name)) continue
      if (path.includes(`${join('i18n', 'locales')}`)) continue
      fragments.push(await readFile(path, 'utf8'))
    }
  }
  await walk(root)
  return fragments.join('\n')
}

async function main() {
  const { keys: sourceKeys, data: sourceData } = await loadSource()
  const onDisk = (await readdir(LOCALES_DIR)).filter((name) => name.endsWith('.json'))
  const onDiskCodes = onDisk.map((name) => name.slice(0, -'.json'.length)).sort()
  const expected = ['en', ...LOCALES].sort()

  for (const code of expected) {
    if (!onDiskCodes.includes(code)) fail(code, 'missing locale file')
  }
  for (const code of onDiskCodes) {
    if (!expected.includes(code)) fail(code, 'unexpected locale file')
  }

  const rows = []
  for (const locale of LOCALES) {
    const file = join(LOCALES_DIR, `${locale}.json`)
    let raw
    try {
      raw = await readFile(file, 'utf8')
    } catch {
      continue
    }
    let data
    try {
      data = JSON.parse(raw)
    } catch (error) {
      fail(locale, `invalid JSON: ${error instanceof Error ? error.message : String(error)}`)
      rows.push({ locale, status: 'JSON ERROR' })
      continue
    }

    for (const key of duplicateKeys(raw)) fail(locale, `duplicate key: ${key}`)

    const meta = data._meta
    if (meta === null || typeof meta !== 'object') {
      fail(locale, 'missing _meta object')
    } else {
      if (typeof meta.name !== 'string' || meta.name.trim() === '') fail(locale, '_meta.name must be a non-empty string')
      if (meta.dir !== 'ltr' && meta.dir !== 'rtl') fail(locale, '_meta.dir must be "ltr" or "rtl"')
    }

    const localeKeys = Object.keys(data).filter((key) => key !== '_meta')
    const localeKeySet = new Set(localeKeys)
    const missing = sourceKeys.filter((key) => !localeKeySet.has(key))
    const extra = localeKeys.filter((key) => !sourceKeys.includes(key))

    for (const key of missing) fail(locale, `missing key: ${key}`)
    for (const key of extra) fail(locale, `extra key: ${key}`)

    let placeholderIssues = 0
    for (const key of sourceKeys) {
      const sourceValue = sourceData[key]
      const value = data[key]
      if (typeof sourceValue !== 'string') continue
      if (typeof value !== 'string') {
        if (localeKeySet.has(key)) fail(locale, `non-string value for ${key}`)
        continue
      }
      if (!sameSet(placeholders(sourceValue), placeholders(value))) {
        fail(locale, `placeholder mismatch for ${key}`)
        placeholderIssues += 1
      }
      if (value.trim() === '') fail(locale, `empty translation for ${key}`)
    }

    rows.push({
      locale,
      keys: localeKeys.length,
      missing: missing.length,
      extra: extra.length,
      placeholders: placeholderIssues,
      status: missing.length + extra.length + placeholderIssues === 0 ? 'ok' : 'FAIL',
    })
  }

  const sourceText = await collectSourceText()
  const dynamicFamilies = [
    'type',
    'severity',
    'status',
    'sourceStatus',
    'sourceCategory',
    'category',
    'theme',
    'feedGroup',
    'errors',
    'lookup.error',
  ]
  const isDynamic = (key) => dynamicFamilies.some((family) => key.startsWith(`${family}.`))
  const baseKey = (key) => key.replace(/_(zero|one|two|few|many|other)$/, '')
  const unused = sourceKeys.filter((key) => {
    if (isDynamic(key)) return false
    const candidates = [key, baseKey(key)]
    return !candidates.some(
      (candidate) =>
        sourceText.includes(`'${candidate}'`) ||
        sourceText.includes(`\`${candidate}\``) ||
        sourceText.includes(`"${candidate}"`),
    )
  })
  if (unused.length > 0) {
    warnings.push(`${unused.length} English key(s) not referenced in src: ${unused.slice(0, 12).join(', ')}${unused.length > 12 ? '…' : ''}`)
  }

  console.log(`\nPig IOC locale check — source ${SOURCE} (${sourceKeys.length} keys)\n`)
  console.log(pad('locale', 10) + pad('keys', 8) + pad('missing', 9) + pad('extra', 8) + pad('ph', 5) + 'status')
  console.log('-'.repeat(48))
  for (const row of rows) {
    console.log(
      pad(row.locale, 10) +
        pad(String(row.keys ?? '-'), 8) +
        pad(String(row.missing ?? '-'), 9) +
        pad(String(row.extra ?? '-'), 8) +
        pad(String(row.placeholders ?? '-'), 5) +
        row.status,
    )
  }

  if (warnings.length > 0) {
    console.log('\nWarnings:')
    for (const warning of warnings) console.log(`  ! ${warning}`)
  }

  if (errors.length > 0) {
    console.log('\nErrors:')
    for (const error of errors) console.log(`  ✗ ${error.locale}: ${error.message}`)
    console.log(`\n${errors.length} error(s).\n`)
    process.exit(1)
  }
  console.log(`\nAll ${rows.length} locale(s) match ${SOURCE}.\n`)
}

function pad(value, width) {
  return String(value).padEnd(width, ' ')
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
