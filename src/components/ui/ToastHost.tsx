import { useUiStore } from '@/state/ui'

export function ToastHost() {
  const toasts = useUiStore((state) => state.toasts)
  if (toasts.length === 0) return null
  return (
    <div className="toast-host" aria-live="polite" aria-atomic="false">
      {toasts.map((toast) => (
        <div key={toast.id} className="toast" data-tone={toast.tone === 'error' ? 'error' : undefined} role="status">
          {toast.text}
        </div>
      ))}
    </div>
  )
}
