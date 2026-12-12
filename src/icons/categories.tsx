/**
 * Source-category icons.
 *
 * One glyph per intelligence-source category: broadcast for open IOC feeds, a shield
 * for CERTs, an institution for government notices, a briefcase for vendor
 * advisories, people for communities, a speech bubble for WeChat bridges and a flask
 * for research.
 *
 * All glyphs are inline SVG on a 24x24 grid with a 1.7 stroke and
 * `currentColor`; they are decorative by default and cost no network request.
 */
import type { ReactNode } from 'react'
import type { SourceCategory } from '@/types'
import { IconShell } from './base'
import type { IconProps } from './base'

/** Glyphs in the order the product presents source categories. */
const SOURCE_CATEGORY_GLYPHS: Record<SourceCategory, ReactNode> = {
  'open-ioc': (
    <>
      <path d='M5.9 12.6 A5.7 5.7 0 0 1 11.6 18.3' />
      <path d='M5.9 6.9 A11.4 11.4 0 0 1 17.3 18.3' />
      <circle cx={5.9} cy={18.3} r={1.55} fill='currentColor' stroke='none' />
    </>
  ),
  'cert': (
    <>
      <path d='M12 2.9 L19.4 6.1 V11.9 C19.4 16.4 16.4 19.8 12 21.2 C7.6 19.8 4.6 16.4 4.6 11.9 V6.1 Z' />
      <path d='M8.7 12 L11.1 14.4 L15.6 9.4' />
    </>
  ),
  'government': (
    <>
      <path d='M3.4 9.7 L12 3.7 L20.6 9.7' />
      <path d='M4.7 9.7 H19.3' />
      <path d='M6.5 9.7 V19.9 M12 9.7 V19.9 M17.5 9.7 V19.9' />
      <path d='M3.4 19.9 H20.6' />
    </>
  ),
  'vendor': (
    <>
      <rect x={3.4} y={7.7} width={17.2} height={11.3} rx={2.2} />
      <path d='M9 7.7 V6.3 A1.7 1.7 0 0 1 10.7 4.6 H13.3 A1.7 1.7 0 0 1 15 6.3 V7.7' />
      <path d='M3.7 11.6 H20.3' />
    </>
  ),
  'community': (
    <>
      <circle cx={8.7} cy={8.3} r={2.9} />
      <path d='M3.6 19.7 C3.6 15.9 5.7 13.7 8.7 13.7 C11.7 13.7 13.8 15.9 13.8 19.7' />
      <circle cx={17.2} cy={9.4} r={2.1} />
      <path d='M15.9 14 C18.7 14.3 20.3 16.3 20.3 19.7' />
    </>
  ),
  'wechat': (
    <>
      <rect x={3.4} y={4.7} width={17.2} height={12.1} rx={4} />
      <path d='M8.2 16.8 V20.3 L11.8 16.8' />
      <circle cx={9.4} cy={10.7} r={1.12} fill='currentColor' stroke='none' />
      <circle cx={12} cy={10.7} r={1.12} fill='currentColor' stroke='none' />
      <circle cx={14.6} cy={10.7} r={1.12} fill='currentColor' stroke='none' />
    </>
  ),
  'research': (
    <>
      <path d='M9.7 3.4 H14.3 M11 3.4 V9.2 L5.7 17.7 A1.7 1.7 0 0 0 7.1 20.4 H16.9 A1.7 1.7 0 0 0 18.3 17.7 L13 9.2 V3.4' />
      <path d='M7.9 15 H16.1' />
    </>
  ),
}

export interface SourceCategoryIconProps extends IconProps {
  /** Source category to render. */
  category: SourceCategory
}

/** 24x24 inline glyph for an intelligence-source category. */
export function SourceCategoryIcon({ category, size = 24, className, title }: SourceCategoryIconProps): ReactNode {
  return (
    <IconShell size={size} className={className} title={title}>
      {SOURCE_CATEGORY_GLYPHS[category]}
    </IconShell>
  )
}
