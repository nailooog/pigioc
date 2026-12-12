import type { ReactNode } from 'react'
import { WORDMARK_GLYPHS, WORDMARK_HEIGHT, WORDMARK_WIDTH } from './data/wordmark'
import type { BrandMarkVariant, IconProps } from './base'

/**
 * Pig IOC brand mark and lockup.
 *
 * The mark is a pig snout at the centre of a radar scope with a single contact:
 * "a snout on the scope" — the family continuity with Pig BOM is carried by the
 * pink snout and ink nostrils, while the scope ring and teal contact introduce
 * the intelligence/reconnaissance idea.
 *
 * All artwork is inline SVG generated from the same geometry as the files in
 * `public/brand/`, so the header, the favicon and the social card can never
 * drift apart.
 */

/** Brand palette; mirrored by the CSS tokens documented in `docs/BRAND.md`. */
export const BRAND_PALETTE = {
  /** Warm paper background. */
  paper: '#F6F4EF',
  /** Primary ink. */
  ink: '#14171A',
  /** Pig pink, the family accent. */
  pink: '#E58A9E',
  /** Deep-teal intelligence accent. */
  intel: '#1F6F68',
} as const

/** Mark geometry in the shared 64x64 viewBox. */
const MARK = {
  ring: { cx: 32, cy: 32, r: 27.2, width: 4 },
  contact: { cx: 46.8, cy: 17.2, r: 3.4 },
  snout: { x: 15.2, y: 22.8, width: 33.6, height: 19.2, rx: 9.6 },
  nostrils: [
    { x: 25.2, y: 26.9, width: 5, height: 11, rx: 2.5 },
    { x: 33.8, y: 26.9, width: 5, height: 11, rx: 2.5 },
  ],
} as const

/** Rounded-rectangle path helper for the one-colour silhouette. */
function roundedRectPath(x: number, y: number, w: number, h: number, r: number): string {
  return (
    `M${x + r} ${y}H${x + w - r}A${r} ${r} 0 0 1 ${x + w} ${y + r}` +
    `V${y + h - r}A${r} ${r} 0 0 1 ${x + w - r} ${y + h}` +
    `H${x + r}A${r} ${r} 0 0 1 ${x} ${y + h - r}` +
    `V${y + r}A${r} ${r} 0 0 1 ${x + r} ${y}Z`
  )
}

const SNOUT_SILHOUETTE = [
  roundedRectPath(MARK.snout.x, MARK.snout.y, MARK.snout.width, MARK.snout.height, MARK.snout.rx),
  ...MARK.nostrils.map((nostril) =>
    roundedRectPath(nostril.x, nostril.y, nostril.width, nostril.height, nostril.rx),
  ),
].join('')

/** Colour mark: ink-and-`currentColor` scope, pig-pink snout, teal contact. */
function ColorMark(): ReactNode {
  return (
    <>
      <circle
        cx={MARK.ring.cx}
        cy={MARK.ring.cy}
        r={MARK.ring.r}
        fill='none'
        stroke='currentColor'
        strokeWidth={MARK.ring.width}
      />
      <circle cx={MARK.contact.cx} cy={MARK.contact.cy} r={MARK.contact.r} fill={BRAND_PALETTE.intel} />
      <rect
        x={MARK.snout.x}
        y={MARK.snout.y}
        width={MARK.snout.width}
        height={MARK.snout.height}
        rx={MARK.snout.rx}
        fill={BRAND_PALETTE.pink}
      />
      {MARK.nostrils.map((nostril) => (
        <rect
          key={nostril.x}
          x={nostril.x}
          y={nostril.y}
          width={nostril.width}
          height={nostril.height}
          rx={nostril.rx}
          fill={BRAND_PALETTE.ink}
        />
      ))}
    </>
  )
}

/** One-colour mark: nostrils are cut out of the snout silhouette. */
function MonoMark(): ReactNode {
  return (
    <>
      <circle
        cx={MARK.ring.cx}
        cy={MARK.ring.cy}
        r={MARK.ring.r}
        fill='none'
        stroke='currentColor'
        strokeWidth={MARK.ring.width}
      />
      <circle cx={MARK.contact.cx} cy={MARK.contact.cy} r={MARK.contact.r} fill='currentColor' />
      <path d={SNOUT_SILHOUETTE} fill='currentColor' fillRule='evenodd' />
    </>
  )
}

export interface BrandMarkProps extends IconProps {
  /** `color` (default) or `mono`. See {@link BrandMarkVariant}. */
  variant?: BrandMarkVariant
}

/**
 * The Pig IOC mark on its own: usable from 16px favicons to large standalone
 * artwork.
 *
 * In the `color` variant the scope ring is drawn with `currentColor`, so the
 * mark adapts automatically to light and dark headers while the snout stays
 * pig-pink. `mono` renders the whole mark in `currentColor`.
 */
export function BrandMark({ size = 24, className, title, variant = 'color' }: BrandMarkProps): ReactNode {
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox='0 0 64 64'
      width={size}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      focusable='false'
    >
      {title ? <title>{title}</title> : null}
      {variant === 'mono' ? <MonoMark /> : <ColorMark />}
    </svg>
  )
}

const LOCKUP_ASPECT = WORDMARK_WIDTH / WORDMARK_HEIGHT

export interface BrandLockupProps extends IconProps {
  /** `color` (default) or `mono`. See {@link BrandMarkVariant}. */
  variant?: BrandMarkVariant
}

/**
 * Mark plus "Pig IOC" wordmark.
 *
 * `size` is the rendered height of the lockup; the height is fixed and the
 * width is derived from the intrinsic aspect ratio, so the wordmark can never
 * be squashed. The wordmark is outlined from Manrope (SIL OFL 1.1), so no web
 * font is needed and no layout shift can occur.
 */
export function BrandLockup({ size = 28, className, title, variant = 'color' }: BrandLockupProps): ReactNode {
  const width = Math.round(size * LOCKUP_ASPECT * 100) / 100
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox={`0 0 ${WORDMARK_WIDTH} ${WORDMARK_HEIGHT}`}
      width={width}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      focusable='false'
    >
      {title ? <title>{title}</title> : null}
      {variant === 'mono' ? <MonoMark /> : <ColorMark />}
      {WORDMARK_GLYPHS.map((glyph, index) => (
        <path
          key={index}
          d={glyph.d}
          fill={glyph.accent && variant !== 'mono' ? BRAND_PALETTE.pink : 'currentColor'}
        />
      ))}
    </svg>
  )
}
