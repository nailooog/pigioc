/** Type declarations for scripts/data/gate.mjs. */
export interface GateSnapshot {
  indicators: number
  active: number | null
  byType: Record<string, number> | null
  buildId: string | null
  generatedAt: string | null
}

export interface GateResult {
  ok: boolean
  failures: string[]
  warnings: string[]
  drop: number
  growth: number
}

export declare const GATE_DEFAULTS: { maxDrop: number; maxGrowth: number; minIndicators: number }
export declare function readSnapshot(data: unknown): GateSnapshot | null
export declare function compareSnapshot(
  current: GateSnapshot | null,
  previous: GateSnapshot | null,
  options?: { maxDrop?: number; maxGrowth?: number; minIndicators?: number },
): GateResult
export declare function checkRedistribution(meta: unknown): {
  ok: boolean
  failures: string[]
  warnings: string[]
}
export declare function evaluateGate(options: {
  currentPath: string
  previousPath: string | null
  maxDrop?: number
  maxGrowth?: number
  minIndicators?: number
  log?: object
}): Promise<GateResult & { current: GateSnapshot | null; previous: GateSnapshot | null }>
