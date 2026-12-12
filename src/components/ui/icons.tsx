/**
 * Interface icon set: 16px grid, 1.6 stroke, currentColor.
 * Brand and data-type icons live in `@/icons` and are owned by the brand system.
 */
import type { ReactNode } from 'react'

export interface UiIconProps {
  size?: number
  className?: string
  strokeWidth?: number
}

interface BaseProps extends UiIconProps {
  children: ReactNode
  viewBox?: string
}

function Icon({ size = 16, className, strokeWidth = 1.6, children, viewBox = '0 0 16 16' }: BaseProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox={viewBox}
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  )
}

export function SearchIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <circle cx="7" cy="7" r="4.4" />
      <path d="m10.4 10.4 3 3" />
    </Icon>
  )
}

export function ArrowRightIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M2.8 8h10.4" />
      <path d="m9.4 4.2 3.8 3.8-3.8 3.8" />
    </Icon>
  )
}

export function ArrowLeftIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M13.2 8H2.8" />
      <path d="M6.6 4.2 2.8 8l3.8 3.8" />
    </Icon>
  )
}

export function ExternalIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M6.6 3.4H3.4v9.2h9.2V9.4" />
      <path d="M9.4 3.4h3.2v3.2" />
      <path d="M12.6 3.4 7.4 8.6" />
    </Icon>
  )
}

export function CopyIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <rect x="5.6" y="5.6" width="7" height="7" rx="1.5" />
      <path d="M10.4 5.6V4.9a1.5 1.5 0 0 0-1.5-1.5H4.9a1.5 1.5 0 0 0-1.5 1.5v4a1.5 1.5 0 0 0 1.5 1.5h.7" />
    </Icon>
  )
}

export function CheckIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="m3.2 8.4 3.2 3.2 6.4-7.2" />
    </Icon>
  )
}

export function CloseIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="m4 4 8 8M12 4l-8 8" />
    </Icon>
  )
}

export function SunIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <circle cx="8" cy="8" r="3" />
      <path d="M8 1.4v1.5M8 13.1v1.5M1.4 8h1.5M13.1 8h1.5M3.3 3.3l1.1 1.1M11.6 11.6l1.1 1.1M12.7 3.3l-1.1 1.1M4.4 11.6l-1.1 1.1" />
    </Icon>
  )
}

export function MoonIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M13.2 9.6A5.6 5.6 0 1 1 6.4 2.8a4.6 4.6 0 0 0 6.8 6.8Z" />
    </Icon>
  )
}

export function MonitorIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <rect x="2" y="2.8" width="12" height="8.4" rx="1.3" />
      <path d="M5.6 13.6h4.8M8 11.2v2.4" />
    </Icon>
  )
}

export function GlobeIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <circle cx="8" cy="8" r="5.8" />
      <path d="M2.2 8h11.6" />
      <path d="M8 2.2c1.7 1.6 2.6 3.5 2.6 5.8S9.7 12.4 8 13.8C6.3 12.4 5.4 10.5 5.4 8S6.3 3.8 8 2.2Z" />
    </Icon>
  )
}

export function MenuIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M2.6 4.4h10.8M2.6 8h10.8M2.6 11.6h10.8" />
    </Icon>
  )
}

export function ChevronDownIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="m4.2 6.2 3.8 3.8 3.8-3.8" />
    </Icon>
  )
}

export function ChevronRightIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="m6.2 4.2 3.8 3.8-3.8 3.8" />
    </Icon>
  )
}

export function FilterIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M2.4 3.4h11.2L9.4 8.2v4.2l-2.8-1.4V8.2Z" />
    </Icon>
  )
}

export function AlertIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M8 2.2 14 13H2Z" />
      <path d="M8 6.2v3.2M8 11.4v.1" />
    </Icon>
  )
}

export function InfoIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <circle cx="8" cy="8" r="5.9" />
      <path d="M8 7.3v3.5M8 4.9v.1" />
    </Icon>
  )
}

export function MapPinIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M8 14s4.3-4.1 4.3-7.2a4.3 4.3 0 1 0-8.6 0C3.7 9.9 8 14 8 14Z" />
      <circle cx="8" cy="6.7" r="1.6" />
    </Icon>
  )
}

export function DatabaseIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <ellipse cx="8" cy="4" rx="4.9" ry="1.9" />
      <path d="M3.1 4v7.6c0 1.1 2.2 2 4.9 2s4.9-.9 4.9-2V4" />
      <path d="M3.1 7.8c0 1.1 2.2 2 4.9 2s4.9-.9 4.9-2" />
    </Icon>
  )
}

export function CodeIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="m5.4 4.6-4 3.4 4 3.4M10.6 4.6l4 3.4-4 3.4" />
    </Icon>
  )
}

export function DownloadIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M8 2.4v7.2" />
      <path d="m5 6.8 3 3 3-3" />
      <path d="M2.8 11.6v1.3a.9.9 0 0 0 .9.9h8.6a.9.9 0 0 0 .9-.9v-1.3" />
    </Icon>
  )
}

export function TerminalIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <rect x="1.8" y="2.6" width="12.4" height="10.8" rx="1.4" />
      <path d="m4.6 6.4 2 1.8-2 1.8M8.6 10.2h2.8" />
    </Icon>
  )
}

export function LayersIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="m8 2.2 5.8 3L8 8.4l-5.8-3.2Z" />
      <path d="m2.2 8 5.8 3.2L13.8 8" />
      <path d="m2.2 10.8 5.8 3.2 5.8-3.2" />
    </Icon>
  )
}

export function ActivityIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M1.8 8.6h2.7l1.8-5 2.6 8.6 1.6-4.2h3.7" />
    </Icon>
  )
}

export function ShieldIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M8 1.8 13.2 4v4.3c0 2.9-2 5-5.2 6-3.2-1-5.2-3.1-5.2-6V4Z" />
      <path d="m5.8 7.8 1.5 1.5 2.9-3" />
    </Icon>
  )
}

export function SignalIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M2.2 11.8a8.2 8.2 0 0 1 11.6 0" opacity="0.45" />
      <path d="M4.4 9.6a5 5 0 0 1 7.2 0" opacity="0.7" />
      <path d="M6.6 7.4a2.2 2.2 0 0 1 2.8 0" />
      <circle cx="8" cy="11.9" r="0.9" fill="currentColor" stroke="none" />
    </Icon>
  )
}

export function ClockIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <circle cx="8" cy="8" r="5.9" />
      <path d="M8 4.6V8l2.3 1.4" />
    </Icon>
  )
}

export function RefreshIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M13.2 8a5.2 5.2 0 1 1-1.5-3.7" />
      <path d="M13.4 2.8v3.4H10" />
    </Icon>
  )
}

export function LockIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <rect x="3.4" y="7" width="9.2" height="6.6" rx="1.4" />
      <path d="M5.4 7V5.4a2.6 2.6 0 0 1 5.2 0V7" />
    </Icon>
  )
}

export function ListIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M5.6 4.2h7.6M5.6 8h7.6M5.6 11.8h7.6" />
      <path d="M2.8 4.2v.1M2.8 8v.1M2.8 11.8v.1" />
    </Icon>
  )
}

export function SlidersIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M2.4 4.4h6.2M11.4 4.4h2.2M2.4 11.6h2.2M7.4 11.6h6.2" />
      <circle cx="9.9" cy="4.4" r="1.5" />
      <circle cx="5.9" cy="11.6" r="1.5" />
    </Icon>
  )
}

export function HashIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M6.2 2.4 4.8 13.6M11.2 2.4 9.8 13.6M2.4 5.8h11.2M2 10.2h11.2" />
    </Icon>
  )
}

export function LinkIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <path d="M6.6 9.4a2.7 2.7 0 0 0 3.8 0l2-2a2.7 2.7 0 0 0-3.8-3.8l-1.2 1.2" />
      <path d="M9.4 6.6a2.7 2.7 0 0 0-3.8 0l-2 2a2.7 2.7 0 0 0 3.8 3.8l1.2-1.2" />
    </Icon>
  )
}

export function ServerIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <rect x="2.2" y="2.4" width="11.6" height="4.4" rx="1.2" />
      <rect x="2.2" y="9.2" width="11.6" height="4.4" rx="1.2" />
      <path d="M4.8 4.6v.1M4.8 11.4v.1" />
    </Icon>
  )
}

export function CompassIcon(props: UiIconProps) {
  return (
    <Icon {...props}>
      <circle cx="8" cy="8" r="5.9" />
      <path d="m10 6-1.2 2.8L6 10l1.2-2.8Z" />
    </Icon>
  )
}
