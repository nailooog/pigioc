import { describe, expect, it } from 'vitest'
import { classify, detectWhitelistSignal } from '../../scripts/lib/classify.mjs'

function classifyEvidence(overrides: Record<string, unknown> = {}) {
  return classify({
    type: 'domain',
    value: 'evil.example.com',
    tags: [],
    categories: [],
    contexts: [],
    sourceId: 'unknown-source',
    sourceCategories: ['open-ioc'],
    ...overrides,
  })
}

describe('keyword classification', () => {
  it('maps phishing context to phishing', () => {
    const result = classifyEvidence({ contexts: ['Fake login page used for credential phishing'] })
    expect(result.categories).toContain('phishing')
    expect(result.severity).toBe('high')
  })

  it('maps C2 keywords', () => {
    const result = classifyEvidence({ contexts: ['QakBot C2 server beaconing to command-and-control'] })
    expect(result.categories[0]).toBe('c2')
    expect(['high', 'critical']).toContain(result.severity)
  })

  it('handles Chinese keywords', () => {
    const result = classifyEvidence({ contexts: ['该域名用于钓鱼网站和木马传播'] })
    expect(result.categories).toContain('phishing')
    expect(result.categories).toContain('malware')
  })

  it('prefers more specific categories over generic ones', () => {
    const result = classifyEvidence({ contexts: ['LockBit ransomware affiliate infrastructure'] })
    expect(result.categories[0]).toBe('ransomware')
    expect(result.categories).toContain('ransomware')
  })
})

describe('source-specific overrides', () => {
  it('applies the Feodo Tracker override', () => {
    const result = classifyEvidence({ sourceId: 'abusech-feodo-ipblocklist-json' })
    expect(result.categories.slice(0, 2)).toEqual(['c2', 'botnet'])
    expect(result.severity).toBe('high')
    expect(result.tags).toContain('feodo')
  })

  it('applies the CISA KEV override', () => {
    const result = classifyEvidence({ sourceId: 'cisa-kev', tags: ['known-exploited'] })
    expect(result.categories).toContain('exploit')
    expect(result.severity).toBe('high')
  })

  it('keeps source tags and known families', () => {
    const result = classifyEvidence({ sourceId: 'abusech-sslbl-cert', contexts: ['Vidar C&C'] })
    expect(result.family).toBe('Vidar')
    expect(result.categories).toContain('c2')
  })
})

describe('fallbacks', () => {
  it('falls back to suspicious when there is threat context but no rule matched', () => {
    const result = classifyEvidence({ contexts: ['some unexplained telemetry'], tags: ['mystery'] })
    expect(result.categories).toEqual(['suspicious'])
  })

  it('falls back to the source-category default for bare lists', () => {
    expect(classifyEvidence({}).categories).toEqual(['suspicious'])
    expect(classifyEvidence({ sourceCategories: ['government'] }).categories).toEqual(['other'])
    expect(classifyEvidence({ sourceCategories: ['community'] }).categories).toEqual(['other'])
  })
})

describe('severity boosts and whitelist signals', () => {
  it('escalates severity for actively exploited context', () => {
    const result = classifyEvidence({ contexts: ['actively exploited zero-day vulnerability'] })
    expect(result.severity).toBe('critical')
  })

  it('detects explicit false-positive tags/context', () => {
    expect(detectWhitelistSignal({ tags: ['false-positive'] }).whitelisted).toBe(true)
    expect(detectWhitelistSignal({ contexts: ['source marked this as a false positive'] }).whitelisted).toBe(true)
    expect(detectWhitelistSignal({ tags: ['c2'] }).whitelisted).toBe(false)
    expect(detectWhitelistSignal({ contexts: ['白名单域名'] }).whitelisted).toBe(true)
  })

  it('reports strong evidence for malicious categories', () => {
    expect(classifyEvidence({ sourceId: 'abusech-feodo-ipblocklist-json' }).strongEvidence).toBe(true)
    expect(classifyEvidence({}).strongEvidence).toBe(false)
  })
})
