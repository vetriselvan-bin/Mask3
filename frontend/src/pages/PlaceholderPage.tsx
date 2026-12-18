import PageHeader from '../components/ui/PageHeader'
import PlaceholderCard from '../components/ui/PlaceholderCard'

interface PlaceholderPageProps {
  title: string
  description: string
  plannedPhase: string
  note: string
}

/** Shared layout for the Phase 1 placeholder pages. Contains no business logic. */
export default function PlaceholderPage({ title, description, plannedPhase, note }: PlaceholderPageProps) {
  return (
    <div data-testid={`page-${title.toLowerCase().replace(/\s+/g, '-')}`}>
      <PageHeader title={title} description={description} />
      <PlaceholderCard>
        <p>{note}</p>
        <p className="mt-3 text-xs uppercase tracking-wide text-slate-400">Planned: {plannedPhase}</p>
      </PlaceholderCard>
    </div>
  )
}
