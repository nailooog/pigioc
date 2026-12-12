import { useEffect } from 'react'
import type { ReactNode } from 'react'
import { useI18n } from '@/i18n'
import { replaceRoute, useRoute } from '@/app/router'
import { useMetaStore } from '@/state/meta'
import { Header } from '@/components/layout/Header'
import { Footer } from '@/components/layout/Footer'
import { DrawerHost } from '@/components/drawers/DrawerHost'
import { ToastHost } from '@/components/ui/ToastHost'
import { DashboardPage } from './app/pages/DashboardPage'
import { LookupPage } from './app/pages/LookupPage'
import { FeedPage } from './app/pages/FeedPage'
import { SourcesPage } from './app/pages/SourcesPage'
import { ApiPage } from './app/pages/ApiPage'

const TITLES: Record<string, string> = {
  '/': 'nav.overview',
  '/lookup': 'nav.lookup',
  '/feed': 'nav.feed',
  '/sources': 'nav.sources',
  '/api': 'nav.api',
}

export function App() {
  const { t } = useI18n()
  const route = useRoute()
  const loadMeta = useMetaStore((state) => state.load)

  useEffect(() => {
    void loadMeta()
  }, [loadMeta])

  useEffect(() => {
    if (route.unknown) replaceRoute('/')
  }, [route.unknown])

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'auto' })
  }, [route.path])

  useEffect(() => {
    const titleKey = TITLES[route.path] ?? 'nav.overview'
    document.title = `Pig IOC — ${t(titleKey)}`
  }, [route.path, t])

  let page: ReactNode
  if (route.path === '/lookup') page = <LookupPage />
  else if (route.path === '/feed') page = <FeedPage />
  else if (route.path === '/sources') page = <SourcesPage />
  else if (route.path === '/api') page = <ApiPage />
  else page = <DashboardPage />

  return (
    <div className="app" data-testid="app">
      <a className="skip-link" href="#main">
        {t('a11y.skipToContent')}
      </a>
      <Header />
      <main id="main" className="app-main" tabIndex={-1}>
        {page}
      </main>
      <Footer />
      <DrawerHost />
      <ToastHost />
    </div>
  )
}
