import { create } from 'zustand'
import type { Indicator } from '@/types'

export interface ToastMessage {
  id: number
  text: string
  tone: 'default' | 'error'
}

interface UiState {
  drawerIndicator: Indicator | null
  openDrawer: (indicator: Indicator) => void
  closeDrawer: () => void
  toasts: ToastMessage[]
  toast: (text: string, tone?: 'default' | 'error') => void
  dismissToast: (id: number) => void
}

let toastId = 0

export const useUiStore = create<UiState>()((set, get) => ({
  drawerIndicator: null,
  openDrawer: (indicator) => set({ drawerIndicator: indicator }),
  closeDrawer: () => set({ drawerIndicator: null }),
  toasts: [],
  toast: (text, tone = 'default') => {
    toastId += 1
    const id = toastId
    set({ toasts: [...get().toasts, { id, text, tone }].slice(-3) })
    window.setTimeout(() => {
      set({ toasts: get().toasts.filter((toast) => toast.id !== id) })
    }, 2600)
  },
  dismissToast: (id) => set({ toasts: get().toasts.filter((toast) => toast.id !== id) }),
}))
