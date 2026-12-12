import { describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { parse as parseYaml } from 'yaml'
import { REPO_ROOT } from './helpers'

const WORKFLOW_DIR = path.join(REPO_ROOT, '.github', 'workflows')

function readWorkflow(name: string): any {
  const file = path.join(WORKFLOW_DIR, name)
  expect(fs.existsSync(file), `${name} should exist`).toBe(true)
  const text = fs.readFileSync(file, 'utf8')
  const document = parseYaml(text) as any
  expect(document, `${name} should parse as YAML`).toBeTruthy()
  return document
}

function triggerOf(document: any): any {
  return document.on ?? document['true'] // tolerate YAML 1.1 parsers that normalise `on` to true
}

function allStepText(document: any): string {
  return (document.jobs ? Object.values(document.jobs) as any[] : [])
    .flatMap((job) => (job.steps ?? []) as any[])
    .map((step) => [step.name, step.run, JSON.stringify(step.with ?? {}), JSON.stringify(step.env ?? {}), step.uses].join(' '))
    .join('\n')
}

describe('GitHub Actions workflows', () => {
  it('ci.yml runs typecheck, tests, sources validation and seed verification', () => {
    const document = readWorkflow('ci.yml')
    const trigger = triggerOf(document)
    expect(trigger.push ?? trigger.pull_request).toBeTruthy()
    expect(document.permissions?.contents).toBe('read')
    const steps = allStepText(document)
    expect(steps).toContain('npm ci')
    expect(steps).toContain('npm run typecheck')
    expect(steps).toContain('npm test')
    expect(steps).toContain('npm run sources:validate')
    expect(steps).toContain('npm run data:seed')
    expect(steps).toContain('npm run data:verify')
  })

  it('sync-intel.yml crawls, verifies, gates and publishes the data release', () => {
    const document = readWorkflow('sync-intel.yml')
    const trigger = triggerOf(document)
    expect(trigger.schedule?.[0]?.cron).toBe('17 */6 * * *')
    expect('workflow_dispatch' in trigger).toBe(true)
    expect(document.permissions?.contents).toBe('write')
    const steps = allStepText(document)
    expect(steps).toContain('npm run crawl')
    expect(steps).toContain('scripts/crawl/gate-sources.mjs')
    expect(steps).toContain('npm run geo:update')
    expect(steps).toContain('npm run data:build')
    expect(steps).toContain('--require-geo')
    expect(steps).toContain('npm run data:verify')
    expect(steps).toContain('scripts/data/gate.mjs')
    expect(steps).toContain('gh release')
    expect(steps).toContain('ioc-data.tar.gz')
    const cacheSteps = (Object.values(document.jobs) as any[])
      .flatMap((job) => job.steps ?? [])
      .filter((step: any) => step.uses === 'actions/cache@v4')
      .map((step: any) => step.with?.path as string)
    expect(cacheSteps).toContain('.crawl-cache')
    expect(cacheSteps).toContain('.geo-cache')
  })

  it('deploy.yml downloads the data release, verifies and deploys to Pages', () => {
    const document = readWorkflow('deploy.yml')
    const trigger = triggerOf(document)
    expect(trigger.push?.branches).toContain('main')
    expect('workflow_dispatch' in trigger).toBe(true)
    expect(trigger.workflow_run?.workflows).toContain('Sync Intel')
    expect(document.permissions?.pages).toBe('write')
    expect(document.permissions?.['id-token']).toBe('write')
    const steps = allStepText(document)
    expect(steps).toContain('gh release download')
    expect(steps).toContain('ioc-data.tar.gz')
    expect(steps).toContain('npm run data:verify')
    expect(steps).toContain('npm run build')
    expect(steps).toContain('actions/configure-pages')
    expect(steps).toContain('actions/upload-pages-artifact')
    expect(steps).toContain('actions/deploy-pages')
    expect(steps).toContain('VITE_BASE')
    expect(steps).toContain('npm run data:verify -- --seed') // fallback path
    expect(document.jobs?.deploy?.environment?.name).toBe('github-pages')
  })

  it('all workflows are valid, pinned to actions versions and schedule-safe', () => {
    for (const name of ['ci.yml', 'sync-intel.yml', 'deploy.yml']) {
      const document = readWorkflow(name)
      expect(Object.keys(document.jobs ?? {}).length).toBeGreaterThan(0)
      const raw = fs.readFileSync(path.join(WORKFLOW_DIR, name), 'utf8')
      const uses = [...raw.matchAll(/uses:\s*([^\s]+)/g)].map((match) => match[1] ?? '')
      for (const action of uses) {
        expect(action, `${name}: ${action} should be pinned to a major version or digest`).toMatch(/@v?\d/)
        expect(action, `${name}: ${action} should be a first-party or well-known action`).toMatch(
          /^(actions\/|docker\/)/,
        )
      }
      expect(raw).toContain('node-version')
      expect(raw).toContain('npm ci')
    }
  })
})
