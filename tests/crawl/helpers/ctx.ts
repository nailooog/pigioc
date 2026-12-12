/**
 * Parser-context factory for unit tests. Mirrors the context object built by
 * `scripts/crawl/run.mjs` without touching the network.
 */
export interface MockResponse {
  text: string
  finalUrl?: string
  status?: number
  contentType?: string
}

export interface ParserCtx {
  source: any
  options: Record<string, any>
  primary?: { text: string; finalUrl: string; status: number; headers?: Headers; cached?: any }
  url: string
  logger: any
  maxRecords: number
  warnings: any[]
  warn: (event: string, fields?: object) => void
  fetch: (url: string, opts?: any) => Promise<MockResponse>
  extractLine: (text: string) => any[]
  now: () => string
}

export interface ContextOptions {
  source?: Record<string, any>
  options?: Record<string, any>
  payload?: string
  url?: string
  responses?: Record<string, MockResponse | (() => MockResponse | Promise<MockResponse>)>
  maxRecords?: number
}

/** Build a parser context with a mocked `fetch`. */
export function makeCtx(opts: ContextOptions = {}): ParserCtx & { requested: string[] } {
  const requested: string[] = []
  const warnings: any[] = []
  const responses = opts.responses ?? {}
  const source = {
    id: 'test-source',
    name: 'Test Source',
    category: 'open-ioc',
    format: 'txt',
    url: 'https://example.org/feed',
    enabled: true,
    redistribute: true,
    license: { name: 'CC0-1.0', url: 'https://creativecommons.org/publicdomain/zero/1.0/' },
    tags: [],
    rateLimitMs: 0,
    timeoutMs: 5000,
    retries: 0,
    maxRecords: 1000,
    options: opts.options ?? {},
    ...opts.source,
  }
  const ctx: ParserCtx = {
    source,
    options: source.options,
    url: opts.url ?? source.url,
    logger: {
      debug: () => {},
      info: () => {},
      warn: () => {},
      error: () => {},
    },
    maxRecords: opts.maxRecords ?? 1000,
    warnings,
    warn: (event: string, fields: object = {}) => {
      warnings.push({ event, ...fields })
    },
    fetch: async (url: string) => {
      requested.push(url)
      const keys = Object.keys(responses)
      const key =
        (keys.includes(url) ? url : undefined) ??
        keys.find((candidate) => url.endsWith(candidate) || url.includes(`?${candidate}`) || url.includes(`&${candidate}`)) ??
        keys
          .filter((candidate) => url.includes(candidate))
          .sort((a, b) => a.length - b.length)[0]
      const entry = key ? responses[key] : undefined
      if (!entry) throw new Error(`unexpected fetch in test: ${url}`)
      const response = typeof entry === 'function' ? await entry() : entry
      return {
        text: response.text,
        finalUrl: response.finalUrl ?? url,
        status: response.status ?? 200,
        contentType: response.contentType,
      } as MockResponse
    },
    extractLine: () => [],
    now: () => new Date().toISOString(),
  }
  if (opts.payload !== undefined) {
    ctx.primary = {
      text: opts.payload,
      finalUrl: source.url,
      status: 200,
    }
  }
  return Object.assign(ctx, { requested })
}

/** Convenience: a primary payload with no network expectations. */
export function makePrimaryCtx(payload: string, options: Record<string, any> = {}, source: Record<string, any> = {}) {
  return makeCtx({ payload, options, source })
}
