import { useEffect, useMemo, useState } from 'react'
import type { WorldGeoJson } from '@/utils/geo'
import { loadWorldGeo } from '@/utils/api'

let cachedGeo: WorldGeoJson | null = null
let pending: Promise<WorldGeoJson> | null = null

/** Share the lazily fetched world geometry between every map instance. */
export function useWorldGeo(): { geo: WorldGeoJson | null; loading: boolean } {
  const [geo, setGeo] = useState<WorldGeoJson | null>(cachedGeo)
  const [loading, setLoading] = useState(cachedGeo === null)

  useEffect(() => {
    if (cachedGeo !== null) {
      setGeo(cachedGeo)
      setLoading(false)
      return
    }
    let active = true
    pending ??= loadWorldGeo()
    void pending.then((result) => {
      cachedGeo = result
      if (!active) return
      setGeo(result)
      setLoading(false)
    })
    return () => {
      active = false
    }
  }, [])

  return useMemo(() => ({ geo, loading }), [geo, loading])
}
