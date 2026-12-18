import type { ReactNode } from 'react'
import { Construction } from 'lucide-react'

interface PlaceholderCardProps {
  title?: string
  children?: ReactNode
}

export default function PlaceholderCard({ title = 'Coming in a later phase', children }: PlaceholderCardProps) {
  return (
    <section className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center shadow-sm">
      <Construction className="mx-auto h-8 w-8 text-slate-400" aria-hidden="true" />
      <h3 className="mt-3 text-base font-semibold text-slate-800">{title}</h3>
      <div className="mx-auto mt-2 max-w-xl text-sm text-slate-600">{children}</div>
    </section>
  )
}
