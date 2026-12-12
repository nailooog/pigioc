/**
 * Threat-category icons.
 *
 * One glyph per ThreatCategory, drawn as recognisable metaphors: a terminal prompt for
 * command-and-control, a bug for malware, a delivery arrow for distribution, a fish
 * hook for phishing, a node mesh for botnets, a magnifier for scanners, a megaphone
 * for spam, an onion for Tor, a relay for proxies, a padlock for ransomware, a bomb
 * for exploits, a crosshair for APTs, a mallet for brute force, an eye for suspicious
 * activity and an ellipsis for everything else.
 *
 * All glyphs are inline SVG on a 24x24 grid with a 1.7 stroke and
 * `currentColor`; they are decorative by default and cost no network request.
 */
import type { ReactNode } from 'react'
import type { ThreatCategory } from '@/types'
import { IconShell } from './base'
import type { IconProps } from './base'

/** Glyphs in the order threat categories are presented. */
const THREAT_GLYPHS: Record<ThreatCategory, ReactNode> = {
  'c2': (
    <>
      <path d='M5.2 5.4 L10.6 12 L5.2 18.6' />
      <path d='M12.9 18.6 H19.6' />
    </>
  ),
  'malware': (
    <>
      <path d='M8.3 8.6 C8.3 6 9.8 4.4 12 4.4 C14.2 4.4 15.7 6 15.7 8.6 V13.9 C15.7 17.4 14 19.7 12 19.7 C10 19.7 8.3 17.4 8.3 13.9 Z' />
      <path d='M9.4 5.4 L7.7 3.2 M14.6 5.4 L16.3 3.2' />
      <path d='M8.3 10.4 L4.7 8.8 M8.3 15 L4.9 15.4 M15.7 10.4 L19.3 8.8 M15.7 15 L19.1 15.4' />
      <path d='M9.2 18.4 L6.9 20.2 M14.8 18.4 L17.1 20.2' />
    </>
  ),
  'malware-distribution': (
    <>
      <path d='M4.6 15.3 V18.6 A1.9 1.9 0 0 0 6.5 20.5 H17.5 A1.9 1.9 0 0 0 19.4 18.6 V15.3' />
      <path d='M12 3.5 V14.3' />
      <path d='M8.3 10.6 L12 14.3 L15.7 10.6' />
    </>
  ),
  'phishing': (
    <>
      <circle cx={8.8} cy={3.9} r={1.45} />
      <path d='M8.8 5.4 V12.6 C8.8 16.5 11.4 19 14.4 19 C17.5 19 19.8 16.4 19.8 12.9' />
      <path d='M19.8 12.9 L18.1 15.1 M19.8 12.9 L21.4 14.6' />
    </>
  ),
  'botnet': (
    <>
      <path d='M12 3.7 L20.3 12 L12 20.3 L3.7 12 Z' />
      <circle cx={12} cy={3.7} r={1.55} fill='currentColor' stroke='none' />
      <circle cx={20.3} cy={12} r={1.55} fill='currentColor' stroke='none' />
      <circle cx={12} cy={20.3} r={1.55} fill='currentColor' stroke='none' />
      <circle cx={3.7} cy={12} r={1.55} fill='currentColor' stroke='none' />
    </>
  ),
  'scanner': (
    <>
      <circle cx={10.6} cy={10.6} r={6.5} />
      <path d='M15.4 15.4 L20.4 20.4' />
      <circle cx={8.3} cy={9.2} r={0.95} fill='currentColor' stroke='none' />
      <circle cx={12.7} cy={8.4} r={0.95} fill='currentColor' stroke='none' />
      <circle cx={11.9} cy={12.3} r={0.95} fill='currentColor' stroke='none' />
    </>
  ),
  'spam': (
    <>
      <path d='M3.2 9.6 L12.4 4.6 V19.4 L3.2 14.4 Z' />
      <path d='M5.6 14.2 V17.4 A1.4 1.4 0 0 0 7 18.8 H8.4' />
      <path d='M15.4 7.8 V16.4' />
      <path d='M18.2 9.2 A5 5 0 0 1 18.2 14.8' />
    </>
  ),
  'tor': (
    <>
      <path d='M12 4.6 C12 6.4 15.1 7.2 16.6 10.2 C18.9 14.6 16.2 20.2 12 20.2 C7.8 20.2 5.1 14.6 7.4 10.2 C8.9 7.2 12 6.4 12 4.6 Z' />
      <path d='M8.9 12 C9.3 15.4 10 17.6 10 17.6 M15.1 12 C14.7 15.4 14 17.6 14 17.6' />
      <path d='M12 4.6 L12 1.8' />
      <path d='M12 3.6 L14 2' />
    </>
  ),
  'proxy': (
    <>
      <rect x={8.2} y={7.7} width={7.6} height={8.6} rx={2} />
      <path d='M3.3 12 H7.7' />
      <path d='M5.6 9.9 L7.9 12 L5.6 14.1' />
      <path d='M16.3 12 H20.7' />
      <path d='M18.4 9.9 L20.7 12 L18.4 14.1' />
    </>
  ),
  'ransomware': (
    <>
      <rect x={4.6} y={11} width={14.8} height={9.4} rx={2.2} />
      <path d='M8.2 11 V7.8 A3.8 3.8 0 0 1 15.8 7.8 V11' />
      <circle cx={12} cy={15.3} r={1.5} fill='currentColor' stroke='none' />
      <path d='M12 15.3 V17.6' />
    </>
  ),
  'exploit': (
    <>
      <circle cx={10.6} cy={14.4} r={6.7} />
      <path d='M15.9 9.1 C17.2 7.8 17 6.2 18.4 4.8' />
      <path d='M18.4 4.8 L20.8 2.4 M18.9 6.8 L21.4 6.6 M17.4 3.6 L17.8 1.6' />
    </>
  ),
  'apt': (
    <>
      <circle cx={12} cy={12} r={7.2} />
      <circle cx={12} cy={12} r={1.7} fill='currentColor' stroke='none' />
      <path d='M12 1.7 V5.2 M12 18.8 V22.3 M1.7 12 H5.2 M18.8 12 H22.3' />
    </>
  ),
  'bruteforce': (
    <>
      <path d='M4 20 L12.2 11.8' />
      <path d='M10.2 7.6 L13.4 4.4 A1.7 1.7 0 0 1 15.8 4.4 L19.6 8.2 A1.7 1.7 0 0 1 19.6 10.6 L16.4 13.8 Z' />
    </>
  ),
  'suspicious': (
    <>
      <path d='M2.8 12 C5.4 7.4 8.6 5.1 12 5.1 C15.4 5.1 18.6 7.4 21.2 12 C18.6 16.6 15.4 18.9 12 18.9 C8.6 18.9 5.4 16.6 2.8 12 Z' />
      <circle cx={12} cy={12} r={3} />
      <circle cx={12} cy={12} r={1.25} fill='currentColor' stroke='none' />
    </>
  ),
  'other': (
    <>
      <circle cx={7} cy={12} r={1.6} fill='currentColor' stroke='none' />
      <circle cx={12} cy={12} r={1.6} fill='currentColor' stroke='none' />
      <circle cx={17} cy={12} r={1.6} fill='currentColor' stroke='none' />
    </>
  ),
}

export interface ThreatIconProps extends IconProps {
  /** Threat category to render. */
  category: ThreatCategory
}

/** 24x24 inline glyph for a normalized threat category. */
export function ThreatIcon({ category, size = 24, className, title }: ThreatIconProps): ReactNode {
  return (
    <IconShell size={size} className={className} title={title}>
      {THREAT_GLYPHS[category]}
    </IconShell>
  )
}
