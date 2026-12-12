/** Type declarations for scripts/lib/bucket.mjs. */
export declare const BUCKET_MAX: Record<string, number>
export declare function fnv1a32(text: string): number
export declare function adaptiveBucketCount(type: string, count: number): number
export declare function bucketOf(type: string, value: string, bucketCount: number): number
export declare function groupIntoBuckets<T>(
  type: string,
  items: T[],
  bucketCount: number,
  valueOf: (item: T) => string,
): Map<number, T[]>
export declare function totalShardCount(countsByType: Record<string, number>): number
