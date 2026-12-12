/**
 * Pig IOC icon system — inline, theme-aware SVG for every branded surface.
 *
 * Three sets share one drawing language (24x24 grid, 1.7 hairline stroke, round
 * caps and joins, `currentColor`) so indicators, sources and threat categories
 * read as one family next to the mark:
 *
 * - {@link BrandMark} / {@link BrandLockup} — the pig-snout scope mark and the
 *   outlined Manrope wordmark.
 * - {@link SourceCategoryIcon} — open IOC feeds, CERTs, government, vendors,
 *   communities, WeChat bridges and research.
 * - {@link TypeIcon} — IPv4/IPv6, domain, URL, MD5/SHA-1/SHA-256, CVE and CIDR.
 * - {@link ThreatIcon} — the fifteen normalized threat categories.
 *
 * Everything is inline SVG: no icon font, no network request, no runtime
 * canvas, and the strokes inherit the current text colour so the same glyph
 * works on light and dark surfaces.
 */

export type { BrandMarkVariant, IconProps, IconShellProps } from './base'
export { IconShell } from './base'

export type { BrandLockupProps, BrandMarkProps } from './brand'
export { BRAND_PALETTE, BrandLockup, BrandMark } from './brand'

export type { SourceCategoryIconProps } from './categories'
export { SourceCategoryIcon } from './categories'

export type { ThreatIconProps } from './threats'
export { ThreatIcon } from './threats'

export type { TypeIconProps } from './types'
export { TypeIcon } from './types'
