import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import http from 'node:http'
import path from 'node:path'
import type { Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createServer } from '../../scripts/serve.mjs'
import { REPO_ROOT, readJson } from './helpers'

const SEED_DIR = path.join(REPO_ROOT, 'public', 'data', 'v1')
const silentLog = { warn: () => {}, error: () => {}, info: () => {}, debug: () => {} }

/** Issue a raw HTTP GET so the client cannot normalise malformed paths. */
function rawPath(base: string, rawPathValue: string): Promise<{ status: number; body: string }> {
  const url = new URL(base)
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host: url.hostname, port: Number(url.port), path: rawPathValue, method: 'GET' },
      (response) => {
        let body = ''
        response.on('data', (chunk) => {
          body += String(chunk)
        })
        response.on('end', () => resolve({ status: response.statusCode ?? 0, body }))
      },
    )
    request.on('error', reject)
    request.end()
  })
}

describe('local data service (scripts/serve.mjs)', () => {
  let server: Server
  let base: string

  beforeAll(async () => {
    const created = createServer({ dir: SEED_DIR, log: silentLog })
    server = created.server
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const address = server.address() as AddressInfo
    base = `http://127.0.0.1:${address.port}`
  })

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })

  it('reports health and dataset build info', async () => {
    const response = await fetch(`${base}/health`)
    expect(response.status).toBe(200)
    const body = (await response.json()) as any
    expect(body.status).toBe('ok')
    expect(body.buildId).toBe(readJson(path.join(SEED_DIR, 'meta.json')).buildId)
    expect(body.indicators).toBeGreaterThan(0)
  })

  it('serves static dataset files with CORS', async () => {
    const response = await fetch(`${base}/api/v1/meta.json`)
    expect(response.status).toBe(200)
    expect(response.headers.get('content-type')).toContain('application/json')
    expect(response.headers.get('access-control-allow-origin')).toBe('*')
    const meta = (await response.json()) as any
    expect(meta.schema).toBe(1)
    const shard = await fetch(`${base}/api/v1/lookup/ipv4/0.json`)
    expect(shard.status).toBe(200)
  })

  it('does exact-match lookups server-side (bucket algorithm)', async () => {
    const shard = readJson(path.join(SEED_DIR, 'lookup', 'ipv4', '0.json'))
    const value = Object.keys(shard.items)[0] as string
    const response = await fetch(`${base}/api/v1/query?value=${encodeURIComponent(value)}&type=ipv4`)
    expect(response.status).toBe(200)
    const body = (await response.json()) as any
    expect(body.found).toBe(true)
    expect(body.indicator.value).toBe(value)
    expect(body.query.bucketCount).toBeGreaterThanOrEqual(1)
  })

  it('accepts defanged values and detects the type', async () => {
    const shard = readJson(path.join(SEED_DIR, 'lookup', 'domain', '0.json'))
    const value = Object.keys(shard.items)[0] as string
    const defanged = value.replace(/\./g, '[.]')
    const response = await fetch(`${base}/api/v1/query?value=${encodeURIComponent(defanged)}`)
    expect(response.status).toBe(200)
    expect(((await response.json()) as any).indicator.value).toBe(value)
  })

  it('returns 404 for valid indicators that are not in the dataset', async () => {
    const response = await fetch(`${base}/api/v1/query?value=11.22.33.44&type=ipv4`)
    expect(response.status).toBe(404)
    const body = (await response.json()) as any
    expect(body.found).toBe(false)
  })

  it('returns 400 for invalid query values', async () => {
    const response = await fetch(`${base}/api/v1/query?value=${encodeURIComponent('not an indicator')}`)
    expect(response.status).toBe(400)
    const body = (await response.json()) as any
    expect(body.found).toBe(false)
  })

  it('supports OPTIONS preflight and rejects unsupported methods', async () => {
    const options = await fetch(`${base}/api/v1/meta.json`, { method: 'OPTIONS' })
    expect(options.status).toBe(204)
    expect(options.headers.get('access-control-allow-methods')).toContain('GET')
    const post = await fetch(`${base}/api/v1/meta.json`, { method: 'POST' })
    expect(post.status).toBe(405)
  })

  it('returns 404 for unknown paths', async () => {
    const response = await fetch(`${base}/api/v1/does-not-exist.json`)
    expect(response.status).toBe(404)
    const root = await fetch(`${base}/somewhere-else`)
    expect(root.status).toBe(404)
  })

  it('rejects malformed percent-encoded paths without crashing (P1 regression)', async () => {
    for (const badPath of ['/api/v1/%', '/api/v1/%ZZ', '/api/v1/%E0%A4%A']) {
      const result = await rawPath(base, badPath)
      expect(result.status, badPath).toBe(400)
      expect(JSON.parse(result.body)).toMatchObject({ error: 'invalid_path' })
      // The server must still be alive for the next request.
      const health = await fetch(`${base}/health`)
      expect(health.status).toBe(200)
    }
  })

  it('rejects encoded path traversal attempts', async () => {
    for (const traversal of [
      '/api/v1/..%2f..%2fpackage.json',
      '/api/v1/%2e%2e%2f%2e%2e%2fpackage.json',
      '/api/v1/lookup/%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd',
    ]) {
      const result = await rawPath(base, traversal)
      expect([400, 404], traversal).toContain(result.status)
      expect(result.body).not.toContain('"name": "pigioc"')
      expect(result.body).not.toContain('root:')
    }
  })
})
