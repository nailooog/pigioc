/**
 * Shared helpers for pipeline tests (offline: no network, no external services).
 */
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import { mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')

export interface RunResult {
  status: number | null
  stdout: string
  stderr: string
}

/** Run a repository script with Node (synchronous, bounded). */
export function runNode(args: string[], options: { timeout?: number; env?: NodeJS.ProcessEnv } = {}): RunResult {
  const result = spawnSync(process.execPath, args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: options.timeout ?? 120_000,
    env: { ...process.env, ...(options.env ?? {}) },
  })
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' }
}

export function makeTempDir(prefix = 'pigioc-test-'): string {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

export function removeTempDir(dir: string): void {
  rmSync(dir, { recursive: true, force: true })
}

export function readJson(file: string): any {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

export function writeJson(file: string, value: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n')
}

/** Recursively list files as sorted repo-relative paths (posix separators). */
export function listFiles(dir: string): string[] {
  const out: string[] = []
  const walk = (current: string) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile()) out.push(full)
    }
  }
  walk(dir)
  return out
}

/** Map of relative path -> file content for determinism comparisons. */
export function snapshotTree(dir: string): Record<string, string> {
  const snapshot: Record<string, string> = {}
  for (const file of listFiles(dir)) {
    const relative = path.relative(dir, file).split(path.sep).join('/')
    snapshot[relative] = fs.readFileSync(file, 'utf8')
  }
  return snapshot
}

/**
 * Write a `.crawl-output/`-compatible fixture directory.
 */
export function writeCrawlInput(
  dir: string,
  observations: unknown[],
  sources: unknown[],
  runSummary?: unknown,
): string {
  fs.mkdirSync(dir, { recursive: true })
  const raw = observations.map((observation) => JSON.stringify(observation)).join('\n') + '\n'
  fs.writeFileSync(path.join(dir, 'raw.ndjson'), raw)
  writeJson(path.join(dir, 'sources.json'), sources)
  if (runSummary) writeJson(path.join(dir, 'run.json'), runSummary)
  return dir
}

export function must<T>(value: T | undefined | null): T {
  if (value === undefined || value === null) throw new Error('unexpectedly missing value')
  return value
}

export function readFixture<T>(name: string): T {
  return readJson(path.join(REPO_ROOT, 'tests', 'data', 'fixtures', name)) as T
}
