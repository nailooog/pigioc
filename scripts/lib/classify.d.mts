/** Type declarations for scripts/lib/classify.mjs. */
export interface ClassificationInput {
  type?: string
  value?: string
  tags?: string[]
  categories?: string[]
  contexts?: string[]
  family?: string | null
  cves?: string[]
  sourceId?: string
  sourceCategories?: string[]
}

export interface ClassificationResult {
  categories: string[]
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  family: string | null
  tags: string[]
  strongEvidence: boolean
  whitelistSignal: boolean
  matchedKeywords: string[]
}

export declare function classificationText(evidence: ClassificationInput): string
export declare function detectWhitelistSignal(
  evidence: Pick<ClassificationInput, 'tags' | 'contexts'>,
  rules?: object,
): { whitelisted: boolean; reason?: string }
export declare function classify(
  evidence: ClassificationInput,
  options?: { rules?: object },
): ClassificationResult
export declare function isSpecificCategory(categories: string[], rules?: object): boolean
