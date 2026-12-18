import { useEffect, useId, useRef, type KeyboardEvent, type ReactNode } from 'react'
import { X } from 'lucide-react'

interface ModalProps {
  title: string
  onClose: () => void
  children: ReactNode
  /** `drawer` slides in from the right (detail / history); `dialog` is centred (forms / confirmations). */
  variant?: 'dialog' | 'drawer'
  size?: 'md' | 'lg' | 'xl'
  /** While true the dialog cannot be dismissed (a request is in flight). */
  busy?: boolean
  testId?: string
}

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'
const WIDTH = { md: 'max-w-lg', lg: 'max-w-2xl', xl: 'max-w-4xl' }
const DRAWER_WIDTH = { md: 'max-w-md', lg: 'max-w-xl', xl: 'max-w-3xl' }

/** Accessible modal: role=dialog, labelled, Escape closes, Tab stays inside, focus returns to the opener. */
export default function Modal({ title, onClose, children, variant = 'dialog', size = 'lg', busy = false, testId }: ModalProps) {
  const titleId = useId()
  const panel = useRef<HTMLDivElement>(null)
  const opener = useRef<Element | null>(null)
  const close = useRef(onClose)
  const isBusy = useRef(busy)
  useEffect(() => {
    close.current = onClose
    isBusy.current = busy
  })

  useEffect(() => {
    opener.current = document.activeElement
    panel.current?.focus()
    return () => {
      if (opener.current instanceof HTMLElement) opener.current.focus()
    }
  }, [])

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.stopPropagation()
      if (!isBusy.current) close.current()
      return
    }
    if (e.key !== 'Tab' || !panel.current) return
    const items = Array.from(panel.current.querySelectorAll<HTMLElement>(FOCUSABLE))
    if (items.length === 0) return
    const first = items[0]
    const last = items[items.length - 1]
    if (e.shiftKey && (document.activeElement === first || document.activeElement === panel.current)) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault()
      first.focus()
    }
  }

  const drawer = variant === 'drawer'
  return (
    <div className={`fixed inset-0 z-50 flex ${drawer ? 'justify-end' : 'items-start justify-center overflow-y-auto p-4 sm:items-center'}`}>
      <div className="fixed inset-0 bg-slate-900/50" aria-hidden="true" onClick={() => !busy && onClose()} />
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        data-testid={testId}
        onKeyDown={onKeyDown}
        className={`relative flex w-full flex-col bg-white shadow-xl focus:outline-none ${
          drawer ? `h-full ${DRAWER_WIDTH[size]} overflow-y-auto` : `${WIDTH[size]} max-h-[calc(100vh-2rem)] overflow-y-auto rounded-xl`
        }`}
      >
        <div className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-slate-200 bg-white px-5 py-4">
          <h2 id={titleId} className="text-lg font-semibold text-slate-900">
            {title}
          </h2>
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            aria-label="Close"
            className="rounded p-1 text-slate-500 hover:bg-slate-100 disabled:opacity-40"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        <div className="space-y-4 p-5">{children}</div>
      </div>
    </div>
  )
}
