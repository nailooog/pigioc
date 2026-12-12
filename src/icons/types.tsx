/**
 * Indicator-type icons.
 *
 * One glyph per published IocType. The hash family shares a hash core and grows more
 * enclosed for the stronger algorithms (bare hash for MD5, ringed hash for SHA-1, and
 * shielded hash for SHA-256) so the three remain distinguishable at 12px.
 *
 * All glyphs are inline SVG on a 24x24 grid with a 1.7 stroke and
 * `currentColor`; they are decorative by default and cost no network request.
 */
import type { ReactNode } from 'react'
import type { IocType } from '@/types'
import { IconShell } from './base'
import type { IconProps } from './base'

/** Glyphs in the order indicator types are presented. */
const TYPE_GLYPHS: Record<IocType, ReactNode> = {
  'ipv4': (
    <>
      <circle cx={7.6} cy={7.6} r={2.2} fill='currentColor' stroke='none' />
      <circle cx={16.4} cy={7.6} r={2.2} fill='currentColor' stroke='none' />
      <circle cx={7.6} cy={16.4} r={2.2} fill='currentColor' stroke='none' />
      <circle cx={16.4} cy={16.4} r={2.2} fill='currentColor' stroke='none' />
    </>
  ),
  'ipv6': (
    <>
      <path d='M12 3.1 L19.7 7.5 V16.5 L12 20.9 L4.3 16.5 V7.5 Z' />
      <circle cx={12} cy={12} r={1.9} fill='currentColor' stroke='none' />
    </>
  ),
  'domain': (
    <>
      <circle cx={12} cy={12} r={8.6} />
      <path d='M3.6 12 H20.4' />
      <path d='M12 3.4 C15.2 6.2 16.2 9 16.2 12 C16.2 15 15.2 17.8 12 20.6' />
      <path d='M12 3.4 C8.8 6.2 7.8 9 7.8 12 C7.8 15 8.8 17.8 12 20.6' />
    </>
  ),
  'url': (
    <>
      <path d='M9.4 14.6 L14.6 9.4' />
      <path d='M12.5 7.3 L14.7 5.1 A3.4 3.4 0 0 1 19.5 9.9 L17.3 12.1' />
      <path d='M11.5 16.7 L9.3 18.9 A3.4 3.4 0 0 1 4.5 14.1 L6.7 11.9' />
    </>
  ),
  'md5': (
    <>
      <path d='M9.2 4.2 L7.6 19.8 M16.4 4.2 L14.8 19.8' />
      <path d='M4.2 9.2 H19.8 M3.6 14.8 H19.2' />
    </>
  ),
  'sha1': (
    <>
      <circle cx={12} cy={12} r={8.6} />
      <path d='M9.6 7.4 L8.4 16.6 M15 7.4 L13.8 16.6' />
      <path d='M7.2 10.4 H17 M6 13.6 H15.8' />
    </>
  ),
  'sha256': (
    <>
      <path d='M12 2.9 L19.4 6.1 V11.9 C19.4 16.4 16.4 19.8 12 21.2 C7.6 19.8 4.6 16.4 4.6 11.9 V6.1 Z' />
      <path d='M10 8.6 L9.1 15 M14.4 8.6 L13.5 15' />
      <path d='M7.8 10.9 H16.2 M7.4 13.9 H15.8' />
    </>
  ),
  'cve': (
    <>
      <path d='M12 3.4 L21.4 19.9 H2.6 Z' />
      <path d='M12 9.4 V14' />
      <circle cx={12} cy={16.9} r={1.05} fill='currentColor' stroke='none' />
    </>
  ),
  'cidr': (
    <>
      <path d='M4.7 12 H19.3' />
      <circle cx={4.7} cy={12} r={1.8} fill='currentColor' stroke='none' />
      <circle cx={12} cy={12} r={1.8} fill='currentColor' stroke='none' />
      <circle cx={19.3} cy={12} r={1.8} fill='currentColor' stroke='none' />
    </>
  ),
}

export interface TypeIconProps extends IconProps {
  /** Indicator type to render. */
  type: IocType
}

/** 24x24 inline glyph for an indicator type (IPv4, domain, hash, CVE, CIDR, ...). */
export function TypeIcon({ type, size = 24, className, title }: TypeIconProps): ReactNode {
  return (
    <IconShell size={size} className={className} title={title}>
      {TYPE_GLYPHS[type]}
    </IconShell>
  )
}
