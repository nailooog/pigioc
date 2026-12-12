import { useEffect, useState } from 'react'
import { BrandLockup } from '@/icons'
import { useI18n } from '@/i18n'
import { useRoute } from '@/app/router'
import { useMetaStore } from '@/state/meta'
import { cx } from '@/utils/cx'
import { CloseIcon, MenuIcon } from '@/components/ui/icons'
import { LanguageMenu, ThemeSegmented, ThemeToggle } from './Menus'

const NAV_ITEMS = [
  { path: '/', key: 'nav.overview', testId: 'nav-home' },
  { path: '/lookup', key: 'nav.lookup', testId: 'nav-lookup' },
  { path: '/feed', key: 'nav.feed', testId: 'nav-feed' },
  { path: '/sources', key: 'nav.sources', testId: 'nav-sources' },
  { path: '/api', key: 'nav.api', testId: 'nav-api' },
] as const

export function Header() {
  const { t, locale, setLocale, locales, formatRelative } = useI18n()
  const route = useRoute()
  const meta = useMetaStore((state) => state.meta)
  const demo = useMetaStore((state) => state.demo)
  const [mobileOpen, setMobileOpen] = useState(false)

  useEffect(() => {
    setMobileOpen(false)
  }, [route.path, route.raw, locale])

  const datasetNote =
    meta !== null ? (demo ? t('header.previewData') : formatRelative(meta.generatedAt)) : ''

  return (
    <header className="site-header">
      <div className="site-header__inner container">
        <a className="brand" href="#/" aria-label="Pig IOC">
          <span className="brand__lockup">
            <BrandLockup size={26} />
          </span>
        </a>

        <nav className="site-nav" aria-label={t('a11y.navigation')}>
          {NAV_ITEMS.map((item) => (
            <a
              key={item.path}
              href={`#${item.path}`}
              className="site-nav__link"
              data-testid={item.testId}
              data-active={route.path === item.path || undefined}
              aria-current={route.path === item.path ? 'page' : undefined}
            >
              {t(item.key)}
            </a>
          ))}
        </nav>

        <div className="site-header__actions">
          {meta !== null ? (
            <a
              className="dataset-chip"
              data-testid="meta-status"
              href="#/api"
              title={`${t('header.build')}: ${meta.buildId}`}
            >
              <span className={cx('status-dot', demo && 'status-dot--preview')} data-status={demo ? 'skipped' : undefined} />
              {demo ? (
                <span className="dataset-chip__label">{t('header.previewData')}</span>
              ) : (
                <>
                  <span className="dataset-chip__label">{t('header.dataset')}</span>
                  <span className="dataset-chip__value">{datasetNote}</span>
                </>
              )}
            </a>
          ) : null}
          <div className="desktop-lang">
            <LanguageMenu />
          </div>
          <ThemeToggle />
          <button
            type="button"
            className="icon-btn mobile-menu-btn"
            aria-label={mobileOpen ? t('a11y.closeMenu') : t('a11y.openMenu')}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((value) => !value)}
          >
            {mobileOpen ? <CloseIcon size={17} /> : <MenuIcon size={17} />}
          </button>
        </div>
      </div>

      {mobileOpen ? (
        <div className="mobile-menu">
          <div className="container mobile-menu__inner">
            <nav className="mobile-menu__nav" aria-label={t('a11y.navigation')}>
              {NAV_ITEMS.map((item) => (
                <a
                  key={item.path}
                  href={`#${item.path}`}
                  className="mobile-menu__link"
                  data-active={route.path === item.path || undefined}
                  aria-current={route.path === item.path ? 'page' : undefined}
                >
                  {t(item.key)}
                </a>
              ))}
            </nav>

            <div className="mobile-menu__section">
              <p className="mobile-menu__heading">{t('a11y.theme')}</p>
              <ThemeSegmented />
            </div>

            <div className="mobile-menu__section">
              <p className="mobile-menu__heading">{t('a11y.language')}</p>
              <div className="mobile-menu__languages">
                {locales.map((entry) => (
                  <button
                    key={entry.code}
                    type="button"
                    lang={entry.code}
                    dir={entry.dir}
                    className="mobile-menu__language"
                    data-active={entry.code === locale || undefined}
                    aria-pressed={entry.code === locale}
                    onClick={() => {
                      void setLocale(entry.code)
                      setMobileOpen(false)
                    }}
                  >
                    <span>{entry.name}</span>
                    {entry.code === locale ? <span className="menu__check">·</span> : null}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </header>
  )
}
