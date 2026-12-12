import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './styles/app.css'
import './styles/ui.css'
import './styles/layout.css'
import './styles/pages.css'
import { I18nProvider, bootstrapI18n } from '@/i18n'
import { initTheme } from '@/state/theme'
import { App } from './App'

const rootElement = document.getElementById('root')
if (!rootElement) throw new Error('Pig IOC: missing #root element')

initTheme()
const initialI18n = await bootstrapI18n()

createRoot(rootElement).render(
  <StrictMode>
    <I18nProvider initial={initialI18n}>
      <App />
    </I18nProvider>
  </StrictMode>,
)
