import { useEffect, useRef } from 'react'
import { useUiStore } from '@/state/ui'
import { useI18n } from '@/i18n'
import { IndicatorDetail } from '@/components/indicators/IndicatorDetail'
import { CloseIcon } from '@/components/ui/icons'

/** Right-hand sheet used by the feed; reuses the full indicator detail view. */
export function DrawerHost() {
  const { t } = useI18n()
  const indicator = useUiStore((state) => state.drawerIndicator)
  const closeDrawer = useUiStore((state) => state.closeDrawer)
  const closeRef = useRef<HTMLButtonElement | null>(null)
  const returnFocusRef = useRef<HTMLElement | null>(null)

  useEffect(() => {
    if (indicator === null) return
    returnFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const timer = window.setTimeout(() => closeRef.current?.focus(), 20)
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeDrawer()
    }
    document.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(timer)
      document.body.style.overflow = previousOverflow
      document.removeEventListener('keydown', onKey)
      returnFocusRef.current?.focus()
    }
  }, [indicator, closeDrawer])

  if (indicator === null) return null

  return (
    <>
      <div className="overlay" onClick={closeDrawer} aria-hidden="true" />
      <div className="drawer" role="dialog" aria-modal="true" aria-label={t('feed.drawerTitle')}>
        <div className="drawer__head">
          <span className="drawer__label">{t('feed.drawerTitle')}</span>
          <button
            type="button"
            className="icon-btn"
            ref={closeRef}
            onClick={closeDrawer}
            aria-label={t('common.close')}
            title={t('common.close')}
          >
            <CloseIcon size={17} />
          </button>
        </div>
        <div className="drawer__body">
          <IndicatorDetail indicator={indicator} variant="drawer" />
        </div>
      </div>
    </>
  )
}
