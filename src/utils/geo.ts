/**
 * Equirectangular world map geometry helpers.
 *
 * The real map is a Natural Earth 110m GeoJSON asset served from
 * `public/geo/`. A coarse public-domain-style continent outline keeps the
 * dashboard legible while the asset is unavailable, and national aggregates
 * are still plotted as points in that case.
 */
export interface WorldFeatureProperties {
  name?: string
  NAME?: string
  name_en?: string
  ADMIN?: string
  iso_a2?: string
  ISO_A2?: string
  iso_a2_eh?: string
  ISO_A2_EH?: string
  iso_3166_1_alpha_2?: string
  [key: string]: unknown
}

export interface WorldGeometry {
  type: 'Polygon' | 'MultiPolygon' | string
  coordinates: unknown
}

export interface WorldFeature {
  type: 'Feature' | string
  id?: string | number
  properties: WorldFeatureProperties | null
  geometry: WorldGeometry | null
}

export interface WorldGeoJson {
  type: string
  features: WorldFeature[]
}

export interface ProjectedFeature {
  /** ISO alpha-2 code when the feature carries one. */
  code: string | null
  name: string
  /** SVG path in projected pixel space. */
  path: string
}

export const MAP_VIEWBOX = { width: 1000, height: 500 } as const

export function projectX(lon: number): number {
  return ((lon + 180) / 360) * MAP_VIEWBOX.width
}

export function projectY(lat: number): number {
  const clamped = Math.max(-85, Math.min(85, lat))
  return ((90 - clamped) / 180) * MAP_VIEWBOX.height
}

function ringPath(ring: readonly (readonly number[])[]): string {
  let path = ''
  for (let index = 0; index < ring.length; index += 1) {
    const point = ring[index]
    if (!point || point.length < 2) continue
    const lon = Number(point[0])
    const lat = Number(point[1])
    if (!Number.isFinite(lon) || !Number.isFinite(lat)) continue
    const x = projectX(lon).toFixed(1)
    const y = projectY(lat).toFixed(1)
    path += `${index === 0 ? 'M' : 'L'}${x} ${y}`
  }
  return path === '' ? '' : `${path}Z`
}

function geometryToPath(geometry: WorldGeometry): string {
  if (geometry.type === 'Polygon' && Array.isArray(geometry.coordinates)) {
    return (geometry.coordinates as unknown[][])
      .map((ring) => ringPath(ring as readonly (readonly number[])[]))
      .join('')
  }
  if (geometry.type === 'MultiPolygon' && Array.isArray(geometry.coordinates)) {
    return (geometry.coordinates as unknown[][][])
      .map((polygon) =>
        (polygon as unknown[][])
          .map((ring) => ringPath(ring as readonly (readonly number[])[]))
          .join(''),
      )
      .join('')
  }
  return ''
}

/** Extract the most likely ISO alpha-2 code from a feature's properties. */
export function featureCode(properties: WorldFeatureProperties | null): string | null {
  if (!properties) return null
  const candidates = [
    properties.iso_a2,
    properties.ISO_A2,
    properties.iso_a2_eh,
    properties.ISO_A2_EH,
    properties.iso_3166_1_alpha_2,
  ]
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') continue
    const code = candidate.trim().toUpperCase()
    if (/^[A-Z]{2}$/.test(code) && code !== '-99') return code
  }
  return null
}

export function featureName(properties: WorldFeatureProperties | null, fallback: string): string {
  if (!properties) return fallback
  const candidates = [properties.name, properties.NAME, properties.name_en, properties.ADMIN]
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim() !== '') return candidate.trim()
  }
  return fallback
}

/** Project a GeoJSON FeatureCollection into SVG paths once. */
export function projectFeatures(geo: WorldGeoJson): ProjectedFeature[] {
  const features: ProjectedFeature[] = []
  for (const feature of geo.features) {
    if (!feature.geometry) continue
    const path = geometryToPath(feature.geometry)
    if (path === '') continue
    features.push({
      code: featureCode(feature.properties),
      name: featureName(feature.properties, featureCode(feature.properties) ?? ''),
      path,
    })
  }
  return features
}

export const FALLBACK_WORLD: WorldGeoJson = {
  type: 'FeatureCollection',
  features: [
    {
      type: 'Feature',
      properties: { name: 'North America' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-168, 65], [-150, 70], [-128, 71], [-105, 72], [-84, 73], [-63, 60], [-55, 48],
            [-66, 43], [-76, 26], [-97, 17], [-105, 21], [-116, 31], [-125, 41], [-140, 59],
            [-168, 65],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Central America' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-97, 17], [-83, 9], [-77, 7], [-83, 15], [-92, 18], [-97, 17],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Greenland' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-45, 60], [-22, 65], [-20, 80], [-42, 83], [-58, 76], [-55, 65], [-45, 60],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'South America' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-78, 9], [-61, 10], [-50, 1], [-35, -5], [-39, -22], [-49, -27], [-58, -39],
            [-69, -55], [-75, -46], [-72, -20], [-81, -4], [-78, 9],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Europe' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-10, 36], [-10, 58], [-22, 66], [-14, 71], [10, 72], [30, 70], [40, 66],
            [40, 55], [30, 45], [28, 41], [16, 42], [10, 44], [2, 44], [-9, 44], [-10, 36],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Africa' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-17, 15], [-17, 30], [0, 36], [11, 37], [32, 32], [43, 12], [51, 12],
            [40, -10], [35, -25], [25, -34], [15, -34], [10, -25], [0, -9], [-10, 5],
            [-17, 15],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Asia' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [40, 66], [70, 76], [105, 78], [140, 74], [180, 68], [180, 58], [160, 54],
            [142, 46], [132, 34], [122, 22], [105, 10], [96, 6], [82, 9], [72, 22],
            [58, 26], [48, 30], [40, 40], [40, 66],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Oceania' },
      geometry: {
        type: 'MultiPolygon',
        coordinates: [
          [
            [
              [112, -10], [131, -12], [145, -16], [153, -28], [150, -38], [139, -38],
              [125, -32], [114, -22], [112, -10],
            ],
          ],
          [
            [
              [172, -34], [179, -37], [174, -42], [167, -46], [166, -38], [172, -34],
            ],
          ],
        ],
      },
    },
    {
      type: 'Feature',
      properties: { name: 'Antarctica' },
      geometry: {
        type: 'Polygon',
        coordinates: [
          [
            [-180, -68], [-90, -72], [0, -70], [90, -72], [180, -68], [180, -88], [-180, -88],
            [-180, -68],
          ],
        ],
      },
    },
  ],
}
