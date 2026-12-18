import type { ReactNode } from 'react'

type Tone = 'green' | 'red' | 'amber' | 'slate' | 'indigo'

const TONES: Record<Tone, string> = {
  green: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  red: 'bg-red-50 text-red-700 ring-red-600/20',
  amber: 'bg-amber-50 text-amber-700 ring-amber-600/20',
  slate: 'bg-slate-100 text-slate-600 ring-slate-500/20',
  indigo: 'bg-brand-50 text-brand-700 ring-brand-600/20',
}

interface StatusBadgeProps {
  tone?: Tone
  children: ReactNode
  testId?: string
}

export default function StatusBadge({ tone = 'slate', children, testId }: StatusBadgeProps) {
  return (
    <span
      data-testid={testId}
      className={`inline-flex items-center rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset ${TONES[tone]}`}
    >
      {children}
    </span>
  )
}
