/** Type declarations for scripts/lib/score.mjs. */
export type IocStatus = 'active' | 'expired' | 'whitelisted'

export interface ScoreSource {
  id?: string
  category?: string
  confidence?: number
  reliability?: number
}

export interface ScoreEvidence {
  type: string
  value?: string
  sources?: ScoreSource[]
  firstSeen?: string | null
  lastSeen?: string | null
  tags?: string[]
  contexts?: string[]
  categories?: string[]
  extraction?: string
  confidence?: number
  severity?: string
  geo?: object
  asn?: object
}

export declare const TTL_DAYS: Record<string, number>
export declare function computeConfidence(
  evidence: ScoreEvidence,
  context: { now: Date; config?: object },
): number
export declare function computeQuality(
  evidence: ScoreEvidence,
  context: { now: Date; config?: object },
): number
export declare function computeStatus(
  evidence: ScoreEvidence,
  context: {
    now: Date
    ttlDays?: Record<string, number>
    classificationRules?: object
  },
): IocStatus
export declare function scoreIndicator(
  evidence: ScoreEvidence,
  context: { now: Date; config?: object; ttlDays?: Record<string, number> },
): { confidence: number; quality: number; status: IocStatus }
