import { BrandLockup } from '@/icons'
import { useI18n } from '@/i18n'
import { useMetaStore } from '@/state/meta'
import { SERVICE_LINKS } from '@/utils/api'

export function Footer() {
  const { t, formatRelative, formatDate } = useI18n()
  const meta = useMetaStore((state) => state.meta)
  const demo = useMetaStore((state) => state.demo)
  const synced = meta !== null ? formatRelative(meta.generatedAt) : ''

  return (
    <footer className="site-footer">
      <div className="container site-footer__inner">
        <div className="site-footer__brand">
          <a className="site-footer__lockup" href="#/" aria-label="Pig IOC">
            <span className="brand__lockup">
              <BrandLockup size={24} />
            </span>
          </a>
          <p className="site-footer__desc">{t('footer.description')}</p>
          {demo ? (
            <p className="demo-banner" role="note">
              {t('footer.demoNotice')}
            </p>
          ) : null}
        </div>

        <div>
          <p className="site-footer__heading">{t('footer.data')}</p>
          <div className="site-footer__links">
            <a href="#/api">{t('nav.api')}</a>
            <a href="#/feed">{t('nav.feed')}</a>
            <a href="#/sources">{t('nav.sources')}</a>
            <a href={SERVICE_LINKS.schema()} target="_blank" rel="noreferrer">
              {t('footer.schema')}
            </a>
          </div>
        </div>

        <div>
          <p className="site-footer__heading">{t('footer.explore')}</p>
          <div className="site-footer__links">
            <a href="#/lookup">{t('nav.lookup')}</a>
            <a href="#/">{t('nav.overview')}</a>
            <a href={SERVICE_LINKS.openapi()} target="_blank" rel="noreferrer">
              {t('footer.openapi')}
            </a>
          </div>
        </div>

        <div>
          <p className="site-footer__heading">{t('footer.dataset')}</p>
          <div className="site-footer__links">
            {meta !== null ? (
              <>
                <a href={meta.license.url} target="_blank" rel="noreferrer">
                  {t('footer.license', { name: meta.license.name })}
                </a>
                {meta.geo.licenseUrl !== undefined ? (
                  <a href={meta.geo.licenseUrl} target="_blank" rel="noreferrer">
                    {t('footer.geoLicense', { name: meta.geo.license })}
                  </a>
                ) : null}
                <span className="mono" style={{ fontSize: 10, color: 'var(--ink-4)' }}>
                  {meta.buildId}
                </span>
              </>
            ) : null}
          </div>
        </div>
      </div>

      <div className="container site-footer__bottom">
        <div className="site-footer__bottom-group">
          <span>© {new Date().getFullYear()} Pig IOC</span>
          <span className="site-footer__separator" aria-hidden="true" />
          <span>{t('footer.noTracking')}</span>
          {meta !== null ? (
            <>
              <span className="site-footer__separator" aria-hidden="true" />
              <span>{t('footer.geoAttribution', { provider: meta.geo.provider })}</span>
            </>
          ) : null}
        </div>
        <div className="site-footer__bottom-group">
          {meta !== null ? (
            <span className="site-footer__status" title={formatDate(meta.generatedAt)}>
              <span className="pulse-dot" />
              {t('footer.synced', { time: synced })}
            </span>
          ) : null}
        </div>
      </div>
    </footer>
  )
}
