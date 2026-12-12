import { useMemo, useState } from 'react'
import type { FormEvent } from 'react'
import { useI18n } from '@/i18n'
import { navigate } from '@/app/router'
import { normalizeInput } from '@/utils/indicator'
import { cx } from '@/utils/cx'
import { SearchIcon } from '@/components/ui/icons'
import { Spinner } from '@/components/ui/primitives'

export function LookupForm({
  variant = 'hero',
  initialValue = '',
  autoFocus = false,
  submitting = false,
  samples = [],
  showHint = true,
}: {
  variant?: 'hero' | 'page'
  initialValue?: string
  autoFocus?: boolean
  submitting?: boolean
  samples?: readonly string[]
  showHint?: boolean
}) {
  const { t } = useI18n()
  const [value, setValue] = useState(initialValue)

  const preview = useMemo(() => {
    const trimmed = value.trim()
    if (trimmed === '') return null
    return normalizeInput(trimmed)
  }, [value])

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const trimmed = value.trim()
    if (trimmed === '') return
    navigate(`/lookup?value=${encodeURIComponent(trimmed)}`)
  }

  const hint = (() => {
    if (preview === null) {
      return <span className="hero__hint-note">{t('lookup.supported')}</span>
    }
    if (!preview.ok) {
      return (
        <span className="hero__hint-note" style={{ color: 'var(--danger)' }}>
          {t(`lookup.error.${preview.reason}`)}
        </span>
      )
    }
    return (
      <>
        {preview.value !== value.trim() ? (
          <span className="hero__hint-note">
            {t('lookup.normalizedTo')} <span className="mono">{preview.value}</span>
          </span>
        ) : null}
        {preview.notes.includes('defanged') ? (
          <span className="hero__hint-note">{t('lookup.note.defanged')}</span>
        ) : null}
        {preview.notes.includes('scheme') ? (
          <span className="hero__hint-note">{t('lookup.note.scheme')}</span>
        ) : null}
      </>
    )
  })()

  return (
    <div className="lookup-form">
      <form className="searchbar" onSubmit={submit} role="search">
        <div className={cx('field', variant === 'hero' ? 'field--lg' : 'field')}>
          <SearchIcon size={variant === 'hero' ? 17 : 15} className="field__icon" />
          <input
            type="text"
            data-testid="lookup-input"
            value={value}
            autoFocus={autoFocus}
            onChange={(event) => setValue(event.target.value)}
            placeholder={t('lookup.placeholder')}
            aria-label={t('lookup.placeholder')}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            enterKeyHint="search"
          />
          {preview !== null && preview.ok ? (
            <span className="detect-chip" aria-hidden="true">
              {t(`type.${preview.type}`)}
            </span>
          ) : null}
        </div>
        <button
          type="submit"
          data-testid="lookup-submit"
          className={cx('btn', 'btn--primary', variant === 'hero' && 'btn--lg')}
          disabled={value.trim() === '' || submitting}
        >
          {submitting ? <Spinner size={13} /> : null}
          {t('lookup.submit')}
        </button>
      </form>

      {showHint ? (
        <div className="hero__hints" aria-live="polite">
          {hint}
          {samples.length > 0 ? (
            <span className="hero__samples">
              <span className="hero__samples-label">{t('lookup.tryExamples')}</span>
              {samples.map((sample) => (
                <button
                  key={sample}
                  type="button"
                  className="hero__sample"
                  title={sample}
                  onClick={() => setValue(sample)}
                >
                  {sample.length > 38 ? `${sample.slice(0, 35)}…` : sample}
                </button>
              ))}
            </span>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}
