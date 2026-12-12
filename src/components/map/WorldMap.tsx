import { useMemo, useRef, useState } from 'react'
import type { GeoStats } from '@/types'
import { useI18n } from '@/i18n'
import { regionName } from '@/utils/format'
import { useWorldGeo } from './useWorldGeo'
import { MAP_VIEWBOX, projectFeatures, projectX, projectY } from '@/utils/geo'

interface HoverState {
  code: string | null
  name: string
  count: number
  x: number
  y: number
}

export function WorldMap({
  stats,
  loading = false,
  onCountryClick,
}: {
  stats: GeoStats | null
  loading?: boolean
  onCountryClick?: (code: string) => void
}) {
  const { t, locale, formatNumber } = useI18n()
  const { geo, loading: geoLoading } = useWorldGeo()
  const features = useMemo(() => (geo !== null ? projectFeatures(geo) : []), [geo])
  const [hover, setHover] = useState<HoverState | null>(null)
  const wrapRef = useRef<HTMLDivElement | null>(null)

  const counts = useMemo(() => {
    const map = new Map<string, number>()
    if (stats !== null) {
      for (const country of stats.countries) map.set(country.code.toUpperCase(), country.count)
    }
    return map
  }, [stats])

  const max = useMemo(() => {
    let value = 0
    for (const count of counts.values()) value = Math.max(value, count)
    return value
  }, [counts])

  const busy = loading || geoLoading
  const featuresHaveCodes = useMemo(() => features.some((feature) => feature.code !== null), [features])

  const intensity = (count: number): number => {
    if (count <= 0 || max <= 0) return 0
    return Math.log(count + 1) / Math.log(max + 1)
  }

  const handleMove = (event: React.MouseEvent<SVGPathElement>, code: string | null, name: string, count: number) => {
    const rect = wrapRef.current?.getBoundingClientRect()
    if (!rect) return
    setHover({
      code,
      name,
      count,
      x: event.clientX - rect.left,
      y: event.clientY - rect.top,
    })
  }

  return (
    <div className="world-map" data-testid="world-map" ref={wrapRef}>
      <a className="map-keyboard-link" href="#/feed">
        {t('dashboard.mapKeyboardLink')}
      </a>
      {busy ? (
        <div className="skeleton" style={{ height: 320, borderRadius: 8, margin: '8px 4px 12px' }} />
      ) : (
        <svg
          className="world-map__svg"
          viewBox={`0 0 ${MAP_VIEWBOX.width} ${MAP_VIEWBOX.height}`}
          role="img"
          aria-label={t('dashboard.mapLabel')}
          onMouseLeave={() => setHover(null)}
        >
          {features.map((feature, index) => {
            const code = feature.code
            const count = code !== null ? counts.get(code) ?? 0 : 0
            const level = intensity(count)
            const clickable = count > 0 && onCountryClick !== undefined
            return (
              <path
                key={`${code ?? feature.name}-${index}`}
                d={feature.path}
                className="map-country"
                data-has-data={count > 0 || undefined}
                style={
                  count > 0
                    ? {
                        fill: `color-mix(in srgb, var(--accent) ${Math.round(18 + level * 62)}%, var(--surface-3))`,
                      }
                    : undefined
                }
                onMouseMove={(event) => handleMove(event, code, feature.name, count)}
                onClick={() => {
                  if (clickable && code !== null) onCountryClick(code)
                }}
                data-country={code ?? undefined}
              />
            )
          })}
          {!featuresHaveCodes && stats !== null
            ? stats.countries.map((country) => {
                const level = intensity(country.count)
                if (country.lat === 0 && country.lon === 0) return null
                const clickable = onCountryClick !== undefined
                return (
                  <circle
                    key={country.code}
                    className="map-point"
                    cx={projectX(country.lon)}
                    cy={projectY(country.lat)}
                    r={1.6 + level * 5.5}
                    style={{ fill: 'var(--accent-strong)', opacity: 0.28 + level * 0.5 }}
                    onMouseMove={(event) => handleMove(event, country.code, country.name, country.count)}
                    onClick={() => {
                      if (clickable) onCountryClick(country.code)
                    }}
                  />
                )
              })
            : null}
        </svg>
      )}

      {hover !== null && hover.count > 0 ? (
        <div className="map-tooltip" style={{ left: hover.x, top: hover.y }}>
          {hover.code !== null ? regionName(hover.code, locale, hover.name) : hover.name}
          <span className="map-tooltip__count">{formatNumber(hover.count)}</span>
        </div>
      ) : null}

      {!busy && counts.size === 0 ? (
        <div className="map-empty">
          <span>{t('dashboard.mapEmpty')}</span>
        </div>
      ) : null}
    </div>
  )
}

export function MapLegend() {
  const { t } = useI18n()
  return (
    <div className="map-legend" aria-hidden="true">
      <span>{t('dashboard.mapFewer')}</span>
      <span className="map-legend__scale" />
      <span>{t('dashboard.mapMore')}</span>
    </div>
  )
}

export function MiniMap({ lat, lon }: { lat: number | undefined; lon: number | undefined }) {
  const { geo } = useWorldGeo()
  const features = useMemo(() => (geo !== null ? projectFeatures(geo) : []), [geo])
  if (lat === undefined || lon === undefined || !Number.isFinite(lat) || !Number.isFinite(lon)) return null
  const x = projectX(lon)
  const y = projectY(lat)
  const width = 260
  const height = 150
  const left = Math.max(0, Math.min(MAP_VIEWBOX.width - width, x - width / 2))
  const top = Math.max(0, Math.min(MAP_VIEWBOX.height - height, y - height / 2))
  return (
    <div className="minimap" aria-hidden="true">
      <svg viewBox={`${left} ${top} ${width} ${height}`} preserveAspectRatio="xMidYMid slice">
        <g>
          {features.map((feature, index) => (
            <path key={index} d={feature.path} className="minimap__land" />
          ))}
        </g>
        <line x1={x - 10} y1={y} x2={x + 10} y2={y} className="minimap__crosshair" />
        <line x1={x} y1={y - 10} x2={x} y2={y + 10} className="minimap__crosshair" />
        <circle cx={x} cy={y} r={3.4} className="minimap__point" />
      </svg>
    </div>
  )
}
