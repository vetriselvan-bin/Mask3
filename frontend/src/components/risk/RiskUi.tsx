import type { ReactNode } from 'react'
import { AlertOctagon, AlertTriangle, ChevronLeft, ChevronRight, Info, ShieldAlert, ShieldCheck, ShieldX } from 'lucide-react'
import StatusBadge from '../ui/StatusBadge'
import { EmptyState, ErrorNotice, Spinner } from '../ui/Feedback'
import type { AsyncState } from '../../hooks/useAsync'
import {
  ACTION_LABEL,
  describeRiskError,
  type EnforcementAction,
  type RiskLevel,
  type Severity,
} from '../../lib/riskMonitoring'

/** Colour is never the only signal: every badge also carries an icon and the word itself. */
export function LevelBadge({ level }: { level: RiskLevel | null }) {
  if (!level) return <span className="text-slate-400">-</span>
  if (level === 'HIGH')
    return (
      <StatusBadge tone="red" testId={`level-${level}`}>
        <ShieldX className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
        HIGH
      </StatusBadge>
    )
  if (level === 'MEDIUM')
    return (
      <StatusBadge tone="amber" testId={`level-${level}`}>
        <ShieldAlert className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
        MEDIUM
      </StatusBadge>
    )
  return (
    <StatusBadge tone="green" testId={`level-${level}`}>
      <ShieldCheck className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
      LOW
    </StatusBadge>
  )
}

const SEVERITY_TONE = { INFO: 'slate', LOW: 'green', MEDIUM: 'amber', HIGH: 'red', CRITICAL: 'red' } as const
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <StatusBadge tone={SEVERITY_TONE[severity]} testId={`severity-${severity}`}>
      {severity === 'CRITICAL' && <AlertOctagon className="mr-1 h-3.5 w-3.5" aria-hidden="true" />}
      {severity === 'HIGH' && <AlertTriangle className="mr-1 h-3.5 w-3.5" aria-hidden="true" />}
      {severity === 'INFO' && <Info className="mr-1 h-3.5 w-3.5" aria-hidden="true" />}
      {severity}
    </StatusBadge>
  )
}

const ACTION_TONE = { ALLOW: 'green', FULL_MASK_FLOOR: 'amber', BLOCK: 'red', REFUSE: 'red' } as const
export function ActionBadge({ action }: { action: EnforcementAction }) {
  return (
    <StatusBadge tone={ACTION_TONE[action]} testId={`action-${action}`}>
      {ACTION_LABEL[action]}
    </StatusBadge>
  )
}

export function Panel({ title, description, actions, testId, children }: {
  title: string
  description?: string
  actions?: ReactNode
  testId?: string
  children: ReactNode
}) {
  return (
    <section data-testid={testId} aria-label={title} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
          {description && <p className="text-xs text-slate-500">{description}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  )
}

/** Loading / error / (optionally) empty states in one place; `children` renders only with real data. */
export function AsyncBoundary<T>({ state, onRetry, loadingLabel, isEmpty, empty, children, testId }: {
  state: AsyncState<T>
  onRetry: () => void
  loadingLabel: string
  isEmpty?: (data: T) => boolean
  empty?: ReactNode
  children: (data: T) => ReactNode
  testId?: string
}) {
  if (state.status === 'loading' || state.status === 'idle') return <Spinner label={loadingLabel} />
  if (state.status === 'error') {
    const err = describeRiskError(state.error)
    return (
      <div className="space-y-2" data-testid={testId ? `${testId}-error` : undefined}>
        <ErrorNotice title={err.title}>
          <p>{err.message}</p>
          {err.requestId && <p className="mt-1 text-xs">Request ID: {err.requestId}</p>}
        </ErrorNotice>
        <button type="button" onClick={onRetry} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  if (isEmpty?.(state.data)) return <>{empty}</>
  return <>{children(state.data)}</>
}

export function NoData({ title, children }: { title: string; children?: ReactNode }) {
  return <EmptyState title={title}>{children}</EmptyState>
}

export function Pager({ page, totalPages, total, noun, onPage, testId }: {
  page: number
  totalPages: number
  total: number
  noun: string
  onPage: (page: number) => void
  testId?: string
}) {
  return (
    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-sm text-slate-600">
      <span data-testid={testId}>
        {total} {noun}
        {total === 1 ? '' : 's'} · page {page} of {totalPages}
      </span>
      <div className="flex gap-2">
        <button type="button" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label={`Previous ${noun} page`}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-medium disabled:opacity-40">
          <ChevronLeft className="h-4 w-4" aria-hidden="true" /> Previous
        </button>
        <button type="button" disabled={page >= totalPages} onClick={() => onPage(page + 1)} aria-label={`Next ${noun} page`}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-medium disabled:opacity-40">
          Next <ChevronRight className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
    </div>
  )
}

export const control =
  'mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-brand-500'
