import { create } from 'zustand'
import type { IntelMeta } from '@/types'
import { ApiError, loadMeta, resetDataset } from '@/utils/api'

export type AsyncStatus = 'idle' | 'loading' | 'ready' | 'error'

interface MetaState {
  status: AsyncStatus
  meta: IntelMeta | null
  demo: boolean
  error: string | null
  load: () => Promise<void>
  reload: () => Promise<void>
}

function messageFor(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.kind === 'http' && error.status === 404) return 'not-found'
    if (error.kind === 'timeout') return 'timeout'
    return error.kind
  }
  return 'network'
}

export const useMetaStore = create<MetaState>()((set, get) => ({
  status: 'idle',
  meta: null,
  demo: false,
  error: null,
  load: async () => {
    const status = get().status
    if (status === 'loading' || status === 'ready') return
    set({ status: 'loading', error: null })
    try {
      const envelope = await loadMeta()
      set({ status: 'ready', meta: envelope.meta, demo: envelope.demo, error: null })
    } catch (error) {
      set({ status: 'error', error: messageFor(error) })
    }
  },
  reload: async () => {
    resetDataset()
    set({ status: 'idle', meta: null, error: null, demo: false })
    await get().load()
  },
}))
