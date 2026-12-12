import type { ReactNode } from 'react'

/**
 * Shared props for the Pig IOC icon system.
 *
 * Every icon is inline SVG: no network request is ever required and the marks
 * inherit the surrounding text colour through `currentColor`.
 */
export interface IconProps {
  /** Rendered width and height in CSS pixels. Defaults to 24. */
  size?: number
  /** Optional class name forwarded to the root `<svg>`. */
  className?: string
  /**
   * Accessible name. When omitted the icon is decorative and hidden from
   * assistive technology; pass a label only for meaningful, standalone icons.
   */
  title?: string
}

/**
 * Visual treatment of the brand mark.
 *
 * - `color` — brand colours. The scope ring is drawn with `currentColor` so the
 *   mark stays legible on light and dark surfaces.
 * - `mono` — single-colour silhouette in `currentColor`, for constrained
 *   contexts (favicons, stamps, watermarks, one-colour print).
 */
export type BrandMarkVariant = 'color' | 'mono'

export interface IconShellProps extends IconProps {
  children: ReactNode
}

/**
 * Shared shell for the 24x24 stroke glyph set: a 1.7 hairline stroke with round
 * caps and joins, drawn in `currentColor`. Decorative by default; pass `title`
 * only for an icon that carries meaning on its own.
 */
export function IconShell({ size = 24, className, title, children }: IconShellProps): ReactNode {
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox='0 0 24 24'
      width={size}
      height={size}
      fill='none'
      stroke='currentColor'
      strokeWidth={1.7}
      strokeLinecap='round'
      strokeLinejoin='round'
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      focusable='false'
    >
      {title ? <title>{title}</title> : null}
      {children}
    </svg>
  )
}
