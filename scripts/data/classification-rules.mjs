/**
 * Classification rules — data-driven configuration for `scripts/lib/classify.mjs`.
 *
 * Edit this file to tune how crawler metadata (tags, categories, context
 * snippets, family labels) maps to the frozen `ThreatCategory`, `Severity` and
 * family fields from `src/types/ioc.ts`. Rules are plain data so they can be
 * reviewed/diffed without touching pipeline logic. See docs/METHODOLOGY.md for
 * the documented behaviour and precedence.
 *
 * Matching notes:
 *  - ASCII keywords match case-insensitively on word boundaries.
 *  - Non-ASCII keywords (e.g. Chinese) match as substrings.
 *  - Every keyword counts at most once per indicator.
 */

/** Canonical display order of threat categories (primary first). */
export const CATEGORY_ORDER = [
  'c2',
  'ransomware',
  'apt',
  'malware',
  'malware-distribution',
  'phishing',
  'botnet',
  'exploit',
  'bruteforce',
  'scanner',
  'spam',
  'tor',
  'proxy',
  'suspicious',
  'other',
]

/** Severity ranking from most to least severe. */
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

/** Base severity contributed by each category. */
export const SEVERITY_BY_CATEGORY = {
  c2: 'high',
  ransomware: 'critical',
  apt: 'critical',
  malware: 'high',
  'malware-distribution': 'medium',
  phishing: 'high',
  botnet: 'high',
  exploit: 'high',
  bruteforce: 'medium',
  scanner: 'low',
  spam: 'low',
  tor: 'low',
  proxy: 'low',
  suspicious: 'medium',
  other: 'info',
}

/**
 * Keyword rules. `weight` scales the per-keyword score; higher-weight keywords
 * (e.g. explicit malware-family names) win ties when several categories match.
 * @type {Array<{category: string, weight: number, keywords: string[]}>}
 */
export const KEYWORD_RULES = [
  {
    category: 'c2',
    weight: 2,
    keywords: [
      'c2',
      'c&c',
      'cnc',
      'command and control',
      'command-and-control',
      'beacon',
      'cobalt strike',
      'cobaltstrike',
      'brute ratel',
      'sliver',
      'metasploit',
      'remote access trojan',
      'rat',
      'implant',
      'team server',
      '远控',
      'c2服务器',
      '命令控制',
    ],
  },
  {
    category: 'ransomware',
    weight: 3,
    keywords: [
      'ransomware',
      'ransom',
      'lockbit',
      'blackcat',
      'alphv',
      'cl0p',
      'clop',
      'revil',
      'conti',
      'royal ransomware',
      'akira',
      'play ransomware',
      'encryptor',
      '勒索',
      '勒索软件',
    ],
  },
  {
    category: 'apt',
    weight: 2,
    keywords: [
      'apt',
      'advanced persistent threat',
      'nation-state',
      'nation state',
      'state-sponsored',
      'state sponsored',
      'espionage',
      'cyber espionage',
      'lazarus',
      'kimsuky',
      'mustang panda',
      'oceanlotus',
      'volt typhoon',
      'salt typhoon',
      '海莲花',
      '摩诃草',
      '蔓灵花',
      '毒云藤',
      'apt组织',
      '网军',
    ],
  },
  {
    category: 'malware',
    weight: 1,
    keywords: [
      'malware',
      'trojan',
      'backdoor',
      'stealer',
      'infostealer',
      'spyware',
      'loader',
      'dropper',
      'rat',
      'keylogger',
      'rootkit',
      'worm',
      'bot',
      '木马',
      '恶意软件',
      '病毒',
      '后门',
      '窃密',
    ],
  },
  {
    category: 'malware-distribution',
    weight: 1,
    keywords: [
      'malspam',
      'malware distribution',
      'malware download',
      'payload delivery',
      'downloader',
      'distribution',
      'drive-by',
      'malvertising',
      'dropper url',
      '恶意链接',
      '传播',
      '下载',
    ],
  },
  {
    category: 'phishing',
    weight: 2,
    keywords: [
      'phishing',
      'phish',
      'credential theft',
      'credential harvesting',
      'fake login',
      'fake bank',
      'smishing',
      'vishing',
      'spoofed',
      '钓鱼',
      '仿冒',
      '钓鱼网站',
      '诈骗',
    ],
  },
  {
    category: 'botnet',
    weight: 2,
    keywords: [
      'botnet',
      'mirai',
      'gafgyt',
      'qbot',
      'qqbot',
      'necrobot',
      'ddos',
      'ddos-for-hire',
      'booter',
      'stresser',
      '僵尸网络',
    ],
  },
  {
    category: 'exploit',
    weight: 1,
    keywords: [
      'exploit',
      'exploited',
      '0day',
      'zero-day',
      'zero day',
      'rce',
      'remote code execution',
      'privilege escalation',
      'vulnerability',
      'actively exploited',
      'in the wild',
      'poc',
      '漏洞',
      '漏洞利用',
      '零日',
    ],
  },
  {
    category: 'bruteforce',
    weight: 1,
    keywords: ['bruteforce', 'brute force', 'brute-force', 'credential stuffing', '密码爆破', '暴力破解'],
  },
  {
    category: 'scanner',
    weight: 1,
    keywords: ['scanner', 'scanning', 'masscan', 'shodan', 'censys', 'port scan', 'honeypot', '扫描', '嗅探'],
  },
  {
    category: 'spam',
    weight: 1,
    keywords: ['spam', 'spamhaus', 'smtp', 'mailer', 'mail bomb', '垃圾邮件', '邮件'],
  },
  {
    category: 'tor',
    weight: 1,
    keywords: ['tor', 'tor exit', 'exit node', 'exit relay', 'onion service', '暗网'],
  },
  {
    category: 'proxy',
    weight: 1,
    keywords: ['proxy', 'open proxy', 'vpn', 'anonymizer', 'anonymiser', '代理', '翻墙'],
  },
  {
    category: 'suspicious',
    weight: 1,
    keywords: ['suspicious', 'unknown threat', 'unclassified', '可疑'],
  },
  {
    category: 'other',
    weight: 1,
    keywords: [],
  },
]

/**
 * Context phrases that escalate severity by one step (max `critical`).
 * @type {RegExp[]}
 */
export const SEVERITY_BOOST_PATTERNS = [
  /\b(actively exploited|in the wild|critical severity|emergency|zero[- ]day|0day)\b/i,
  /(紧急|高危|严重|在野利用|已发现利用)/,
]

/**
 * Known malware / campaign / threat-actor family names, used when the source
 * did not provide an explicit family label.
 * @type {Array<{family: string, patterns: string[]}>}
 */
export const FAMILY_PATTERNS = [
  { family: 'LockBit', patterns: ['lockbit'] },
  { family: 'ALPHV BlackCat', patterns: ['alphv', 'blackcat'] },
  { family: 'Cl0p', patterns: ['cl0p', 'clop ransomware'] },
  { family: 'REvil', patterns: ['revil', 'sodinokibi'] },
  { family: 'Conti', patterns: ['conti'] },
  { family: 'Akira', patterns: ['akira'] },
  { family: 'Emotet', patterns: ['emotet'] },
  { family: 'QakBot', patterns: ['qakbot', 'qbot'] },
  { family: 'TrickBot', patterns: ['trickbot'] },
  { family: 'Dridex', patterns: ['dridex'] },
  { family: 'IcedID', patterns: ['icedid', 'bokbot'] },
  { family: 'Cobalt Strike', patterns: ['cobalt strike', 'cobaltstrike', 'beacon'] },
  { family: 'Mirai', patterns: ['mirai'] },
  { family: 'Gafgyt', patterns: ['gafgyt', 'bashlite'] },
  { family: 'Mozi', patterns: ['mozi'] },
  { family: 'Hajime', patterns: ['hajime'] },
  { family: 'Remcos', patterns: ['remcos'] },
  { family: 'njRAT', patterns: ['njrat'] },
  { family: 'AsyncRAT', patterns: ['asyncrat'] },
  { family: 'VenomRAT', patterns: ['venomrat', 'venom rat'] },
  { family: 'Mirage', patterns: ['mirage'] },
  { family: 'Latrodectus', patterns: ['latrodectus'] },
  { family: 'RedLine', patterns: ['redline'] },
  { family: 'Raccoon', patterns: ['raccoon stealer', 'raccoon'] },
  { family: 'Vidar', patterns: ['vidar'] },
  { family: 'Lumma', patterns: ['lumma'] },
  { family: 'Amadey', patterns: ['amadey'] },
  { family: 'AgentTesla', patterns: ['agenttesla', 'agent tesla'] },
  { family: 'FormBook', patterns: ['formbook'] },
  { family: 'XLoader', patterns: ['xloader'] },
]

/**
 * Source-specific overrides keyed by the stable source id. Overrides take
 * precedence over keyword inference: their categories are placed first and
 * their severity is used as a floor.
 * @type {Record<string, {categories?: string[], severity?: string, family?: string, tags?: string[], fallbackCategory?: string}>}
 */
export const SOURCE_OVERRIDES = {
  'abusech-urlhaus-recent': { categories: ['malware-distribution'], severity: 'medium', tags: ['urlhaus'] },
  'abusech-feodo-ipblocklist': { categories: ['c2', 'botnet'], severity: 'high', tags: ['feodo'] },
  'abusech-feodo-ipblocklist-json': { categories: ['c2', 'botnet'], severity: 'high', tags: ['feodo'] },
  'abusech-threatfox-recent': { categories: ['c2', 'malware'], severity: 'high', tags: ['threatfox'] },
  'abusech-sslbl-cert': { categories: ['c2', 'malware'], severity: 'high', tags: ['sslbl'] },
  'abusech-sslbl-ip': { categories: ['c2', 'malware'], severity: 'high', tags: ['sslbl'] },
  'cisa-kev': { categories: ['exploit'], severity: 'high', tags: ['cisa-kev', 'known-exploited'] },
  'cisa-kev-catalog': { categories: ['exploit'], severity: 'high', tags: ['cisa-kev'] },
  'spamhaus-drop': { categories: ['spam', 'botnet'], severity: 'medium', tags: ['spamhaus'] },
  'tor-exit-nodes': { categories: ['tor'], severity: 'low', tags: ['tor'] },
  'tor-exits': { categories: ['tor'], severity: 'low', tags: ['tor'] },
  'ipsum-aggregator': { categories: ['scanner', 'spam'], severity: 'medium', tags: ['ipsum'] },
  'malwarefilter-phishing-domains': { categories: ['phishing'], severity: 'high', tags: ['malwarefilter'] },
  'malwarefilter-urlhaus-domains': {
    categories: ['malware-distribution'],
    severity: 'medium',
    tags: ['malwarefilter', 'urlhaus'],
  },
  'openphish-public-feed': { categories: ['phishing'], severity: 'high', tags: ['openphish'] },
  'phishtank': { categories: ['phishing'], severity: 'high', tags: ['phishtank'] },
  'tweetfeed-csv': { categories: [], tags: ['tweetfeed'] },
  'tweetfeed-stix': { categories: [], tags: ['tweetfeed'] },
  'otx': { categories: [], tags: ['otx'] },
}

/**
 * Fallback category by source category when no keyword/override matched and no
 * context/tags/family evidence exists.
 * @type {Record<string, string>}
 */
export const SOURCE_CATEGORY_FALLBACK = {
  'open-ioc': 'suspicious',
  cert: 'suspicious',
  government: 'other',
  vendor: 'other',
  community: 'other',
  wechat: 'other',
  research: 'other',
}

/** Categories that count as "specific" (non-generic) for quality scoring. */
export const SPECIFIC_CATEGORIES = new Set(CATEGORY_ORDER.filter((c) => c !== 'suspicious' && c !== 'other'))

/** Tags that indicate the source itself considers the entry benign/false positive. */
export const WHITELIST_TAGS = new Set([
  'whitelist',
  'whitelisted',
  'false-positive',
  'falsepositive',
  'benign',
  'not-malicious',
  'clean',
  'allowlist',
  'allowlisted',
  '白名单',
  '误报',
])

/** Context snippets that explicitly mark an indicator as a false positive. */
export const WHITELIST_PATTERNS = [/(false[- ]positive|误报|白名单|not malicious)/i]

/** Strong-evidence categories used by the benign-infrastructure allowlist policy. */
export const STRONG_EVIDENCE_CATEGORIES = new Set([
  'c2',
  'ransomware',
  'apt',
  'malware',
  'phishing',
  'botnet',
  'exploit',
])

/** Tags that count as strong evidence for allowlist exemption. */
export const STRONG_EVIDENCE_TAGS = new Set([
  'c2',
  'malware',
  'ransomware',
  'phishing',
  'botnet',
  'apt',
  'exploit',
  'known-malicious',
])

/** Default rules bundle consumed by scripts/lib/classify.mjs. */
export const DEFAULT_CLASSIFICATION_RULES = {
  categoryOrder: CATEGORY_ORDER,
  severityOrder: SEVERITY_ORDER,
  severityByCategory: SEVERITY_BY_CATEGORY,
  keywordRules: KEYWORD_RULES,
  severityBoostPatterns: SEVERITY_BOOST_PATTERNS,
  familyPatterns: FAMILY_PATTERNS,
  sourceOverrides: SOURCE_OVERRIDES,
  sourceCategoryFallback: SOURCE_CATEGORY_FALLBACK,
  specificCategories: SPECIFIC_CATEGORIES,
  whitelistTags: WHITELIST_TAGS,
  whitelistPatterns: WHITELIST_PATTERNS,
  strongEvidenceCategories: STRONG_EVIDENCE_CATEGORIES,
  strongEvidenceTags: STRONG_EVIDENCE_TAGS,
}
