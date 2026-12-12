/** Type declarations for scripts/lib/validate.mjs. */
export interface ValidationResult {
  valid: boolean
  reason?: string
  allowlisted?: boolean
  allowlistReason?: string
  bogon?: string
}

export declare const IPV4_BOGONS: Array<{ cidr: string; reason: string }>
export declare const IPV6_BOGONS: Array<{ cidr: string; reason: string }>
export declare const BENIGN_DOMAINS: Set<string>
export declare const BENIGN_IPS: Set<string>
export declare const MIN_CIDR_PREFIX: { 4: number; 6: number }

export declare function classifyIp(address: string): { bogon: true; reason: string } | { bogon: false }
export declare function checkAllowlist(
  value: string,
  type: string,
): { allowlisted: boolean; reason?: string }
export declare function classifyDomainNoise(domain: string): string | null
export declare function validate(
  type: string,
  value: string,
  options?: {
    allowlistMode?: 'reject' | 'flag' | 'off'
    allowlistEvidence?: 'weak' | 'strong'
    minCidrPrefix?: { 4?: number; 6?: number }
  },
): ValidationResult
export declare function validateRaw(raw: string, options?: object): ValidationResult
export declare const VALIDATION_REASON_GROUPS: Record<string, RegExp>
