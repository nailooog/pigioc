/** URL sanitation for feed-provided links: only https is ever rendered. */
export function safeHref(value: string | undefined | null): string | undefined {
  if (typeof value !== 'string' || value.trim() === '') return undefined
  try {
    const url = new URL(value)
    return url.protocol === 'https:' ? url.href : undefined
  } catch {
    return undefined
  }
}

/** Hostname of a safe link, for compact display. */
export function safeHost(value: string | undefined | null): string | undefined {
  const href = safeHref(value)
  if (href === undefined) return undefined
  try {
    return new URL(href).hostname
  } catch {
    return undefined
  }
}
