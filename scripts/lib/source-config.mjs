/**
 * YAML source-catalog loader and runtime validation.
 *
 * Every file under `sources/<category>/` describes one public intelligence
 * source (see `sources/SCHEMA.md`). This module is the single place that:
 *
 *  - discovers and parses the YAML files,
 *  - validates them against the documented schema and licence/redistribution
 *    policy (used by `npm run sources:validate` and defensively by the crawler),
 *  - applies defaults,
 *  - resolves `auth` headers and `${ENV_VAR}` URL templates from the
 *    environment (secrets never live in YAML),
 *  - supports CLI filtering (`--source`, `--category`).
 *
 * Validation always returns data instead of throwing, so the CLI can report
 * every problem in one pass.
 */

import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { parse as parseYaml } from 'yaml'

export const CATEGORIES = ['open-ioc', 'cert', 'government', 'vendor', 'community', 'wechat', 'research']

export const FORMATS = [
  'txt',
  'hosts',
  'csv',
  'json',
  'rss',
  'atom',
  'stix',
  'misp',
  'html-list',
  'html-article',
  'wechat-rss',
  'api',
]

export const IOC_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve', 'cidr']

export const COMPRESSIONS = ['none', 'gzip']

/** Default per-source runtime settings applied after validation. */
export const SOURCE_DEFAULTS = {
  enabled: true,
  redistribute: false,
  rateLimitMs: 1000,
  timeoutMs: 30_000,
  retries: 2,
  maxRecords: 20_000,
  compression: 'none',
  headers: {},
  tags: [],
  iocTypes: [],
  options: {},
}

/**
 * Options accepted per format. Unknown keys are reported as validation errors
 * so a typo can never silently disable a feature.
 *
 * `api.options.pagination` and `misp.options.feedManifest` are deliberate,
 * backwards-compatible extensions documented in `docs/SOURCES.md`.
 */
const FORMAT_OPTIONS = {
  txt: ['skipLines', 'delimiter', 'valueColumn', 'tagsColumn'],
  hosts: ['commentPrefix'],
  csv: ['delimiter', 'skipLines', 'columns'],
  json: ['itemsPath', 'fields'],
  rss: ['fetchArticles', 'maxArticles', 'articleContentSelector', 'includeLinkAsIoc'],
  atom: ['fetchArticles', 'maxArticles', 'articleContentSelector', 'includeLinkAsIoc'],
  'wechat-rss': ['fetchArticles', 'maxArticles', 'articleContentSelector', 'includeLinkAsIoc'],
  stix: [],
  misp: ['feedManifest', 'maxManifestEvents'],
  'html-list': [
    'itemSelector',
    'linkSelector',
    'titleSelector',
    'dateSelector',
    'fetchArticles',
    'maxArticles',
    'articleContentSelector',
  ],
  'html-article': ['urls', 'articleContentSelector', 'maxArticles'],
  api: ['itemsPath', 'fields', 'pagination'],
}

const FIELD_KEYS = ['value', 'type', 'category', 'categories', 'tags', 'family', 'firstSeen', 'lastSeen', 'confidence', 'context']

const PAGINATION_TYPES = ['page', 'offset', 'cursor', 'link']

/** Licences that are compatible with republishing extracted indicator facts. */
const REDISTRIBUTABLE_LICENSE_PATTERNS = [
  /CC0/i,
  /creative\s+commons\s+zero/i,
  /public\s+domain/i,
  /\bunlicense\b/i,
  /\bMIT\b/,
  /\bBSD\b/,
  /\bApache(?:-2\.0)?\b/i,
  /\bOGL\b/,
  /open\s+government\s+licen[cs]e/i,
  /\bCC[ -]?BY(?:[ -]?\d\.\d)?\b/i,
  /licence\s+ouverte/i,
  /\bopen\s+licen[cs]e\b/i,
]

/** Licences that require attribution in the UI/API. */
const ATTRIBUTION_LICENSE_PATTERNS = [
  /\bCC[ -]?BY\b/i,
  /\bOGL\b/i,
  /open\s+government\s+licen[cs]e/i,
  /\bMIT\b/,
  /\bBSD\b/,
  /\bApache\b/i,
  /\bGPL\b/i,
  /CC[ -]?BY[ -]?NC/i,
  /CC[ -]?BY[ -]?SA/i,
  /licence\s+ouverte/i,
]

/** Licences that forbid, or are incompatible with, republishing. */
const NON_REDISTRIBUTABLE_PATTERNS = [/\bNC\b/i, /non[- ]?commercial/i]

/** Marker for a source that needs an environment credential that is missing. */
export class MissingCredentialError extends Error {
  constructor(envName, sourceId) {
    super(`missing environment variable ${envName} required by source ${sourceId}`)
    this.name = 'MissingCredentialError'
    this.envName = envName
    this.sourceId = sourceId
  }
}

/* -------------------------------------------------------------------------- */
/* Discovery and loading                                                      */
/* -------------------------------------------------------------------------- */

/**
 * Recursively discover source YAML files under `sources/`.
 *
 * @param {string} [rootDir]
 * @returns {Promise<Array<{file: string, relPath: string, categoryDir: string}>>}
 */
export async function discoverSourceFiles(rootDir = 'sources') {
  const found = []
  for (const category of CATEGORIES) {
    const dir = path.join(rootDir, category)
    let names
    try {
      names = await readdir(dir)
    } catch {
      continue
    }
    for (const name of names.sort()) {
      if (!/\.ya?ml$/i.test(name)) continue
      const file = path.join(dir, name)
      found.push({ file, relPath: path.relative(rootDir, file), categoryDir: category })
    }
  }
  return found
}

/**
 * Parse one YAML file into a plain object.
 *
 * @param {string} file
 * @returns {Promise<{data: object|null, errors: string[]}>}
 */
export async function readSourceYaml(file) {
  let text
  try {
    text = await readFile(file, 'utf8')
  } catch (error) {
    return { data: null, errors: [`cannot read file: ${error instanceof Error ? error.message : String(error)}`] }
  }
  try {
    const data = parseYaml(text)
    if (data === null || typeof data !== 'object' || Array.isArray(data)) {
      return { data: null, errors: ['file must contain a single YAML mapping'] }
    }
    return { data, errors: [] }
  } catch (error) {
    return { data: null, errors: [`invalid YAML: ${error instanceof Error ? error.message.split('\n')[0] : String(error)}`] }
  }
}

/* -------------------------------------------------------------------------- */
/* Validation helpers                                                         */
/* -------------------------------------------------------------------------- */

const isPlainObject = (value) =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

const isHttpsUrl = (value) => {
  if (typeof value !== 'string') return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:'
  } catch {
    return false
  }
}

const isInteger = (value) => typeof value === 'number' && Number.isInteger(value)

function validateFieldsMap(fields, addError, prefix) {
  if (!isPlainObject(fields)) {
    addError(`${prefix} must be a mapping`)
    return
  }
  for (const [key, value] of Object.entries(fields)) {
    if (!FIELD_KEYS.includes(key)) addError(`${prefix}.${key} is not a supported field (${FIELD_KEYS.join(', ')})`)
    const integer = Number.isInteger(value) && value >= 0
    if (!integer && (typeof value !== 'string' || value.trim().length === 0)) {
      addError(`${prefix}.${key} must be a non-empty string or a non-negative column index`)
    }
  }
}

function validateFormatOptions(source, addError, addWarning) {
  const { format, options } = source
  const allowed = FORMAT_OPTIONS[format]
  if (!allowed) return
  if (!isPlainObject(options)) {
    addError('options must be a mapping')
    return
  }
  for (const key of Object.keys(options)) {
    if (!allowed.includes(key)) addError(`options.${key} is not supported by format "${format}" (allowed: ${allowed.join(', ') || 'none'})`)
  }
  const options_ = options
  switch (format) {
    case 'txt':
      if (options_.skipLines !== undefined && (!isInteger(options_.skipLines) || options_.skipLines < 0)) addError('options.skipLines must be a non-negative integer')
      if (options_.delimiter !== undefined && options_.delimiter !== null && typeof options_.delimiter !== 'string') addError('options.delimiter must be a string or null')
      if (options_.valueColumn !== undefined && !(isInteger(options_.valueColumn) || typeof options_.valueColumn === 'string')) addError('options.valueColumn must be an integer or column name')
      if (options_.tagsColumn !== undefined && !(isInteger(options_.tagsColumn) || typeof options_.tagsColumn === 'string')) addError('options.tagsColumn must be an integer or column name')
      break
    case 'hosts':
      if (options_.commentPrefix !== undefined && (typeof options_.commentPrefix !== 'string' || options_.commentPrefix.length === 0)) addError('options.commentPrefix must be a non-empty string')
      break
    case 'csv':
      if (options_.delimiter !== undefined && (typeof options_.delimiter !== 'string' || options_.delimiter.length === 0)) addError('options.delimiter must be a non-empty string')
      if (options_.skipLines !== undefined && (!isInteger(options_.skipLines) || options_.skipLines < 0)) addError('options.skipLines must be a non-negative integer')
      if (options_.columns !== undefined) {
        if (!isPlainObject(options_.columns)) addError('options.columns must be a mapping')
        else validateFieldsMap(options_.columns, addError, 'options.columns')
      }
      break
    case 'json':
    case 'api':
      if (options_.itemsPath !== undefined && (typeof options_.itemsPath !== 'string' || options_.itemsPath.length === 0)) addError('options.itemsPath must be a non-empty string')
      if (options_.fields !== undefined) validateFieldsMap(options_.fields, addError, 'options.fields')
      if (format === 'api' && options_.pagination !== undefined) {
        const pagination = options_.pagination
        if (!isPlainObject(pagination)) addError('options.pagination must be a mapping')
        else {
          if (pagination.type !== undefined && !PAGINATION_TYPES.includes(pagination.type)) addError(`options.pagination.type must be one of ${PAGINATION_TYPES.join(', ')}`)
          for (const key of ['param', 'pageSizeParam', 'offsetParam', 'nextPath', 'cursorParam']) {
            if (pagination[key] !== undefined && typeof pagination[key] !== 'string') addError(`options.pagination.${key} must be a string`)
          }
          for (const key of ['start', 'maxPages', 'pageSize']) {
            if (pagination[key] !== undefined && (!isInteger(pagination[key]) || pagination[key] < 0)) addError(`options.pagination.${key} must be a non-negative integer`)
          }
          const unknown = Object.keys(pagination).filter((key) => !['type', 'param', 'start', 'maxPages', 'pageSizeParam', 'pageSize', 'offsetParam', 'nextPath', 'cursorParam'].includes(key))
          for (const key of unknown) addError(`options.pagination.${key} is not supported`)
        }
      }
      break
    case 'rss':
    case 'atom':
    case 'wechat-rss': {
      if (options_.fetchArticles !== undefined && typeof options_.fetchArticles !== 'boolean') addError('options.fetchArticles must be a boolean')
      if (options_.maxArticles !== undefined && (!isInteger(options_.maxArticles) || options_.maxArticles < 1 || options_.maxArticles > 100)) addError('options.maxArticles must be an integer between 1 and 100')
      if (options_.articleContentSelector !== undefined && (typeof options_.articleContentSelector !== 'string' || options_.articleContentSelector.length === 0)) addError('options.articleContentSelector must be a non-empty CSS selector string')
      if (options_.includeLinkAsIoc !== undefined && typeof options_.includeLinkAsIoc !== 'boolean') addError('options.includeLinkAsIoc must be a boolean')
      if (options_.fetchArticles === true && options_.maxArticles === undefined) addWarning('fetchArticles is enabled without maxArticles; the crawler defaults to 20')
      break
    }
    case 'html-list':
      if (options_.itemSelector === undefined) addError('options.itemSelector is required for html-list sources')
      else if (typeof options_.itemSelector !== 'string' || options_.itemSelector.length === 0) addError('options.itemSelector must be a non-empty CSS selector string')
      for (const key of ['linkSelector', 'titleSelector', 'dateSelector', 'articleContentSelector']) {
        if (options_[key] !== undefined && (typeof options_[key] !== 'string' || options_[key].length === 0)) addError(`options.${key} must be a non-empty CSS selector string`)
      }
      if (options_.fetchArticles !== undefined && typeof options_.fetchArticles !== 'boolean') addError('options.fetchArticles must be a boolean')
      if (options_.maxArticles !== undefined && (!isInteger(options_.maxArticles) || options_.maxArticles < 1 || options_.maxArticles > 100)) addError('options.maxArticles must be an integer between 1 and 100')
      if (options_.fetchArticles === true && options_.maxArticles === undefined) addWarning('fetchArticles is enabled without maxArticles; the crawler defaults to 20')
      break
    case 'html-article': {
      if (!Array.isArray(options_.urls) || options_.urls.length === 0) addError('options.urls must be a non-empty array of article URLs for html-article sources')
      else {
        if (options_.urls.length > 25) addError('options.urls supports at most 25 article URLs')
        for (const url of options_.urls) {
          if (!isHttpsUrl(url)) addError(`options.urls entry is not an https URL: ${String(url)}`)
        }
      }
      if (options_.articleContentSelector !== undefined && (typeof options_.articleContentSelector !== 'string' || options_.articleContentSelector.length === 0)) addError('options.articleContentSelector must be a non-empty CSS selector string')
      if (options_.maxArticles !== undefined && (!isInteger(options_.maxArticles) || options_.maxArticles < 1)) addError('options.maxArticles must be a positive integer')
      break
    }
    case 'misp':
      if (options_.feedManifest !== undefined && typeof options_.feedManifest !== 'boolean') addError('options.feedManifest must be a boolean')
      break
    default:
      break
  }
}

/**
 * Validate and normalize one raw source definition.
 *
 * @param {object} raw parsed YAML content
 * @param {{file?: string, relPath?: string, categoryDir?: string, seenIds?: Set<string>, seenUrls?: Map<string,string>}} [context]
 * @returns {{source: object|null, errors: string[], warnings: string[]}}
 */
export function validateSource(raw, context = {}) {
  const errors = []
  const warnings = []
  const addError = (message) => errors.push(message)
  const addWarning = (message) => warnings.push(message)
  if (!isPlainObject(raw)) return { source: null, errors: ['source definition must be a mapping'], warnings }

  const source = { ...raw }

  // id -------------------------------------------------------------------
  if (source.id === undefined) addError('id is required')
  else if (typeof source.id !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(source.id)) addError('id must match [a-z0-9][a-z0-9-]*')
  else if (context.seenIds?.has(source.id)) addError(`duplicate id "${source.id}"`)
  else if (context.relPath) {
    const expected = `${source.id}.yaml`
    if (path.basename(context.relPath) !== expected) {
      addWarning(`file name should be "${expected}" (found "${path.basename(context.relPath)}")`)
    }
  }

  // name / category / format / url ---------------------------------------
  if (source.name === undefined) addError('name is required')
  else if (typeof source.name !== 'string' || source.name.trim().length === 0) addError('name must be a non-empty string')
  else if (source.name.length > 120) addError('name must be at most 120 characters')

  if (source.category === undefined) addError('category is required')
  else if (!CATEGORIES.includes(source.category)) addError(`category must be one of ${CATEGORIES.join(', ')}`)
  else if (context.categoryDir && context.categoryDir !== source.category) {
    addError(`category "${source.category}" does not match directory "sources/${context.categoryDir}/"`)
  }

  if (source.format === undefined) addError('format is required')
  else if (!FORMATS.includes(source.format)) addError(`format must be one of ${FORMATS.join(', ')}`)

  if (source.url === undefined) addError('url is required')
  else if (typeof source.url !== 'string') addError('url must be a string')
  else if (!isHttpsUrl(source.url)) {
    // `${ENV_VAR}` templates are resolved before the https check at runtime;
    // for validation we substitute a dummy value.
    const resolved = source.url.replace(/\$\{[A-Z0-9_]+\}/g, 'dummy')
    if (!isHttpsUrl(resolved)) addError('url must be an absolute https URL')
    else if (!/\$\{[A-Z0-9_]+\}/.test(source.url)) addError('url must be an absolute https URL')
  }

  if (source.homepage !== undefined && !isHttpsUrl(source.homepage)) addError('homepage must be an absolute https URL')

  // enabled / redistribute / licence -------------------------------------
  if (source.enabled !== undefined && typeof source.enabled !== 'boolean') addError('enabled must be a boolean')
  if (source.redistribute !== undefined && typeof source.redistribute !== 'boolean') addError('redistribute must be a boolean')
  const redistribute = source.redistribute ?? SOURCE_DEFAULTS.redistribute
  if (source.redistribute === undefined) {
    addWarning('redistribute is not set explicitly; defaulting to false (indicators will not be published)')
  }

  if (source.license === undefined) addError('license is required (name and url)')
  else if (!isPlainObject(source.license)) addError('license must be a mapping with name and url')
  else {
    if (typeof source.license.name !== 'string' || source.license.name.trim().length === 0) addError('license.name is required')
    if (!isHttpsUrl(source.license.url)) addError('license.url must be an absolute https URL')
    const licenseName = String(source.license.name ?? '')
    if (redistribute) {
      const incompatible = NON_REDISTRIBUTABLE_PATTERNS.some((pattern) => pattern.test(licenseName))
      const allowed = REDISTRIBUTABLE_LICENSE_PATTERNS.some((pattern) => pattern.test(licenseName))
      if (!allowed || incompatible) {
        addError(
          `redistribute: true requires a licence that permits republication (CC0, CC-BY, CC-BY-SA, public domain, Unlicense, MIT/BSD/Apache, OGL); got "${licenseName}"`,
        )
      }
    }
  }

  if (source.attribution !== undefined) {
    if (typeof source.attribution !== 'string' || source.attribution.trim().length === 0) addError('attribution must be a non-empty string')
    else if (source.attribution.length > 300) addError('attribution must be at most 300 characters')
  }
  const licenseName = typeof source.license?.name === 'string' ? source.license.name : ''
  const attributionRequired = ATTRIBUTION_LICENSE_PATTERNS.some((pattern) => pattern.test(licenseName))
  if (attributionRequired && source.attribution === undefined) {
    addError(`attribution is required for license "${licenseName}"`)
  }

  // language / tags / iocTypes ------------------------------------------
  if (source.language !== undefined && (typeof source.language !== 'string' || !/^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(source.language))) {
    addError('language must be a BCP-47 style tag such as "en" or "zh-CN"')
  }
  if (source.tags !== undefined) {
    if (!Array.isArray(source.tags)) addError('tags must be an array of strings')
    else {
      if (source.tags.length > 20) addError('tags supports at most 20 entries')
      for (const tag of source.tags) {
        if (typeof tag !== 'string' || tag.trim().length === 0) addError('tags entries must be non-empty strings')
        else if (tag.length > 40) addError(`tag "${tag.slice(0, 20)}…" is too long (max 40)`)
      }
    }
  }
  if (source.iocTypes !== undefined) {
    if (!Array.isArray(source.iocTypes)) addError('iocTypes must be an array')
    else {
      for (const type of source.iocTypes) {
        if (!IOC_TYPES.includes(type)) addError(`iocTypes entry "${String(type)}" must be one of ${IOC_TYPES.join(', ')}`)
      }
    }
  }

  // runtime tuning -------------------------------------------------------
  const numericRules = [
    ['rateLimitMs', 0, 600_000],
    ['timeoutMs', 1_000, 300_000],
    ['retries', 0, 10],
    ['maxRecords', 1, 1_000_000],
  ]
  for (const [key, min, max] of numericRules) {
    if (source[key] === undefined) continue
    if (!isInteger(source[key]) || source[key] < min || source[key] > max) addError(`${key} must be an integer between ${min} and ${max}`)
  }
  if (source.compression !== undefined && !COMPRESSIONS.includes(source.compression)) addError(`compression must be one of ${COMPRESSIONS.join(', ')}`)
  if (source.encoding !== undefined) {
    if (typeof source.encoding !== 'string') addError('encoding must be a string')
    else {
      try {
        // eslint-disable-next-line no-new
        new TextDecoder(source.encoding)
      } catch {
        addError(`encoding "${source.encoding}" is not supported by TextDecoder`)
      }
    }
  }
  if (source.headers !== undefined) {
    if (!isPlainObject(source.headers)) addError('headers must be a mapping of header name to value')
    else {
      const entries = Object.entries(source.headers)
      if (entries.length > 20) addError('headers supports at most 20 entries')
      for (const [key, value] of entries) {
        if (typeof value !== 'string') addError(`headers.${key} must be a string`)
        if (/^(authorization|cookie)$/i.test(key)) addError(`headers.${key} must not contain credentials; use "auth" instead`)
      }
    }
  }
  if (source.auth !== undefined) {
    if (!isPlainObject(source.auth)) addError('auth must be a mapping')
    else {
      if (typeof source.auth.env !== 'string' || !/^[A-Z][A-Z0-9_]*$/.test(source.auth.env)) addError('auth.env must be an environment variable name')
      if (typeof source.auth.header !== 'string' || source.auth.header.trim().length === 0) addError('auth.header is required')
      if (source.auth.header && /^(authorization|cookie)$/i.test(source.auth.header)) addWarning('auth.header should usually be a vendor-specific header such as "Auth-Key"')
    }
  }
  if (source.notes !== undefined) {
    if (typeof source.notes !== 'string') addError('notes must be a string')
    else if (source.notes.length > 500) addError('notes must be at most 500 characters')
  }
  if (source.options !== undefined && !isPlainObject(source.options)) addError('options must be a mapping')
  else if (source.format) validateFormatOptions({ format: source.format, options: source.options ?? {} }, addError, addWarning)

  // policy checks --------------------------------------------------------
  if (source.category === 'wechat' && typeof source.url === 'string' && /mp\.weixin\.qq\.com/i.test(source.url)) {
    addError('direct mp.weixin.qq.com scraping is not allowed; use an RSS-bridge feed URL')
  }
  if (typeof source.url === 'string' && /(?:login|signin|paywall|subscribe)\./i.test(source.url)) {
    addWarning('url looks like a login page; do not crawl content behind authentication')
  }
  if (source.enabled === false && source.notes === undefined) {
    addWarning('disabled source without notes: document why it is disabled')
  }
  if (typeof source.url === 'string' && context.seenUrls?.has(source.url)) {
    addWarning(`url is already configured by source "${context.seenUrls.get(source.url)}"`)
  }

  if (errors.length > 0) return { source: null, errors, warnings }
  return { source: normalizeSource(source), errors, warnings }
}

/** Apply runtime defaults to a validated source. */
export function normalizeSource(source) {
  return {
    ...SOURCE_DEFAULTS,
    ...source,
    enabled: source.enabled ?? SOURCE_DEFAULTS.enabled,
    redistribute: source.redistribute ?? SOURCE_DEFAULTS.redistribute,
    rateLimitMs: source.rateLimitMs ?? SOURCE_DEFAULTS.rateLimitMs,
    timeoutMs: source.timeoutMs ?? SOURCE_DEFAULTS.timeoutMs,
    retries: source.retries ?? SOURCE_DEFAULTS.retries,
    maxRecords: source.maxRecords ?? SOURCE_DEFAULTS.maxRecords,
    compression: source.compression ?? SOURCE_DEFAULTS.compression,
    headers: { ...(source.headers ?? {}) },
    tags: [...(source.tags ?? [])],
    iocTypes: [...(source.iocTypes ?? [])],
    options: { ...(source.options ?? {}) },
    license: { name: source.license?.name, url: source.license?.url },
  }
}

/**
 * Load and validate the whole catalog.
 *
 * @param {object} [options]
 * @param {string} [options.rootDir]
 * @param {object} [options.logger]
 * @returns {Promise<{sources: object[], entries: Array<{file: string, relPath: string, source: object|null, errors: string[], warnings: string[]}>, errors: string[], warnings: string[]}>}
 */
export async function loadSources(options = {}) {
  const rootDir = options.rootDir ?? 'sources'
  const files = await discoverSourceFiles(rootDir)
  const entries = []
  const sources = []
  const seenIds = new Set()
  const seenUrls = new Map()
  for (const item of files) {
    const { data, errors: readErrors } = await readSourceYaml(item.file)
    if (readErrors.length > 0) {
      entries.push({ ...item, source: null, errors: readErrors, warnings: [] })
      continue
    }
    const result = validateSource(data, {
      file: item.file,
      relPath: item.relPath,
      categoryDir: item.categoryDir,
      seenIds,
      seenUrls,
    })
    if (result.source) {
      seenIds.add(result.source.id)
      if (typeof result.source.url === 'string') seenUrls.set(result.source.url, result.source.id)
      sources.push(result.source)
    }
    entries.push({ ...item, source: result.source, errors: result.errors, warnings: result.warnings })
  }
  const errors = entries.flatMap((entry) => entry.errors.map((message) => `${entry.relPath}: ${message}`))
  const warnings = entries.flatMap((entry) => entry.warnings.map((message) => `${entry.relPath}: ${message}`))
  return { sources, entries, errors, warnings }
}

/* -------------------------------------------------------------------------- */
/* Credentials and URL templates                                              */
/* -------------------------------------------------------------------------- */

/**
 * Resolve `auth` headers and `${ENV_VAR}` templates for a source.
 *
 * @param {object} source normalized source
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {{url: string, headers: Record<string,string>, secrets: string[]}}
 * @throws {MissingCredentialError} when a required variable is not set
 */
export function resolveSourceRuntime(source, env = process.env) {
  const headers = { ...(source.headers ?? {}) }
  const secrets = []
  let url = source.url
  const templateVars = [...String(source.url).matchAll(/\$\{([A-Z0-9_]+)\}/g)].map((match) => match[1])
  for (const name of templateVars) {
    const value = env[name]
    if (!value) throw new MissingCredentialError(name, source.id)
    secrets.push(value)
    url = url.split(`\${${name}}`).join(value)
  }
  if (source.auth) {
    const value = env[source.auth.env]
    if (!value) throw new MissingCredentialError(source.auth.env, source.id)
    headers[source.auth.header] = value
    secrets.push(value)
  }
  return { url, headers, secrets }
}

/** Redact any resolved secret from a string (used for logs/run metadata). */
export function redactSecrets(text, secrets = []) {
  let out = String(text)
  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length > 0) out = out.split(secret).join('[redacted]')
  }
  return out
}

/**
 * Apply CLI filters (`--source`, `--category`) to the catalog.
 *
 * @param {object[]} sources
 * @param {{ids?: string[], categories?: string[]}} [filters]
 * @returns {{selected: object[], unknownIds: string[]}}
 */
export function filterSources(sources, filters = {}) {
  const ids = filters.ids?.filter(Boolean) ?? []
  const categories = filters.categories?.filter(Boolean) ?? []
  const knownIds = new Set(sources.map((source) => source.id))
  const unknownIds = ids.filter((id) => !knownIds.has(id))
  const selected = sources.filter((source) => {
    if (ids.length > 0 && !ids.includes(source.id)) return false
    if (categories.length > 0 && !categories.includes(source.category)) return false
    return true
  })
  return { selected, unknownIds }
}
