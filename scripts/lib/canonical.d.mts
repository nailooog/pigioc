/**
 * Type declarations for scripts/lib/canonical.mjs (used by vitest TS tests).
 * These mirror the JSDoc-annotated JavaScript implementation.
 */
export type IocType =
  | 'ipv4'
  | 'ipv6'
  | 'domain'
  | 'url'
  | 'md5'
  | 'sha1'
  | 'sha256'
  | 'cve'
  | 'cidr'

export declare const IOC_TYPES: IocType[]
export declare const IP_TYPES: IocType[]
export declare const HASH_TYPES: IocType[]
export declare const HASH_LENGTHS: Record<'md5' | 'sha1' | 'sha256', number>
export declare const TYPE_RANK: Record<string, number>

export declare function refang(input: unknown): string
export declare function defang(value: unknown): string

export declare function parseIPv4(text: string): number[] | null
export declare function ipv4ToInt(text: string): number | null
export declare function intToIPv4(value: number): string
export declare function canonicalizeIPv4(raw: unknown): string | null

export declare function parseIPv6(text: string): number[] | null
export declare function formatIPv6(groups: number[]): string
export declare function canonicalizeIPv6(raw: unknown): string | null

export declare function canonicalizeDomain(raw: unknown): string | null
export declare function canonicalizeUrl(raw: unknown): string | null
export declare function canonicalizeHash(
  raw: unknown,
  typeHint?: 'md5' | 'sha1' | 'sha256',
): string | null
export declare function hashTypeOf(value: string): IocType | null
export declare function canonicalizeCve(raw: unknown, options?: { maxYear?: number }): string | null

export declare function parseCidr(
  raw: string,
): { version: 4 | 6; network: bigint; prefix: number; hostBits: bigint } | null
export declare function canonicalizeCidr(raw: unknown): string | null

export declare function canonicalizeValue(type: IocType | string, raw: unknown): string | null
export declare function normalizeValue(
  type: IocType | string,
  raw: unknown,
): { ok: boolean; type: string | null; value: string | null; reason?: string }
export declare function detectType(raw: unknown): {
  type: IocType | null
  value: string | null
  confidence: number
  reason?: string
}
