import { Link } from 'react-router-dom'
import PageHeader from '../components/ui/PageHeader'
import StatusBadge from '../components/ui/StatusBadge'
import { STRATEGIES, strategySpec, type StrategyName } from '../lib/policies'

/**
 * Synthetic demonstration of catalogue masking strategies. Does not call the database, does not send values to the
 * API, and does not re-implement the server masking engine. Live masking of query results happens only in the SQL
 * Playground through POST /api/query/execute.
 */
interface DemoRow {
  id: string
  field: string
  detectedType: string
  role: 'Admin' | 'Support' | 'Analyst'
  decision: 'ALLOW' | 'MASK' | 'DENY'
  strategy: StrategyName | null
  /** Fixed synthetic demo input — never from a customer database. */
  syntheticOriginal: string
  /** Fixed illustration of catalogue behaviour for this strategy (not a live engine output). */
  illustratedMasked: string
  note: string
}

const DEMO_ROWS: DemoRow[] = [
  {
    id: 'email',
    field: 'email (synthetic)',
    detectedType: 'EMAIL',
    role: 'Analyst',
    decision: 'MASK',
    strategy: 'EMAIL_MASK',
    syntheticOriginal: 'demo.user@example.com',
    illustratedMasked: 'd***@example.com',
    note: 'Catalogue EMAIL_MASK keeps a short local-part prefix; domain left visible in this illustration.',
  },
  {
    id: 'phone',
    field: 'mobile (synthetic)',
    detectedType: 'MOBILE_NUMBER',
    role: 'Support',
    decision: 'MASK',
    strategy: 'PARTIAL_MASK',
    syntheticOriginal: '+91-90000-00000',
    illustratedMasked: '+91-******-0000',
    note: 'Catalogue PARTIAL_MASK keeps a few leading/trailing characters.',
  },
  {
    id: 'aadhaar',
    field: 'national id (synthetic)',
    detectedType: 'AADHAAR',
    role: 'Analyst',
    decision: 'MASK',
    strategy: 'FULL_MASK',
    syntheticOriginal: '0000-0000-0000',
    illustratedMasked: '************',
    note: 'Catalogue FULL_MASK replaces the whole value. Strongest mask.',
  },
  {
    id: 'deny',
    field: 'card number (synthetic)',
    detectedType: 'CARD_NUMBER',
    role: 'Analyst',
    decision: 'DENY',
    strategy: null,
    syntheticOriginal: '4111-1111-1111-1111',
    illustratedMasked: '— (query refused)',
    note: 'A DENY policy refuses the query before any value is returned. No masked output is produced.',
  },
  {
    id: 'admin-allow',
    field: 'city (synthetic)',
    detectedType: 'NONE',
    role: 'Admin',
    decision: 'ALLOW',
    strategy: null,
    syntheticOriginal: 'Bengaluru',
    illustratedMasked: 'Bengaluru (unchanged)',
    note: 'ALLOW returns the value as-is when policy permits. Still only synthetic demo data here.',
  },
]

export default function MaskingComparisonPage() {
  return (
    <div data-testid="page-masking-comparison" className="space-y-6">
      <PageHeader
        title="Masking Comparison"
        description="Side-by-side illustration of how catalogue masking strategies transform synthetic demo values for different roles. This page does not query a database and does not call the masking engine."
      />

      <div
        role="note"
        className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950"
        data-testid="synthetic-disclaimer"
      >
        <p className="font-semibold">Synthetic demonstration only</p>
        <p className="mt-1">
          Original values below are fixed placeholders (example.com / zeros). They are not customer PII and were not
          loaded from SQLite or PostgreSQL. Illustrated masked outputs follow the published strategy catalogue labels —
          they are not live engine results. For real, server-enforced masking, run a SELECT in the{' '}
          <Link to="/sql-playground" className="font-medium text-brand-800 underline hover:no-underline">
            SQL Playground
          </Link>
          .
        </p>
      </div>

      <section className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-left text-sm" data-testid="masking-demo-table">
          <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
            <tr>
              {['Field', 'Role', 'Decision', 'Strategy', 'Synthetic original', 'Illustrated masked', 'Notes'].map((h) => (
                <th key={h} scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {DEMO_ROWS.map((row) => {
              const spec = row.strategy ? strategySpec(row.strategy) : undefined
              return (
                <tr key={row.id} data-testid={`mask-demo-${row.id}`} className="align-top">
                  <td className="px-3 py-3">
                    <p className="font-medium text-slate-900">{row.field}</p>
                    <p className="text-xs text-slate-500">{row.detectedType}</p>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 text-slate-700">{row.role}</td>
                  <td className="px-3 py-3">
                    <StatusBadge tone={row.decision === 'DENY' ? 'red' : row.decision === 'MASK' ? 'indigo' : 'green'}>
                      {row.decision}
                    </StatusBadge>
                  </td>
                  <td className="px-3 py-3 text-slate-800">
                    {spec ? (
                      <>
                        <p className="font-medium">{spec.label}</p>
                        <p className="text-xs text-slate-500">{spec.name}</p>
                      </>
                    ) : (
                      <span className="text-slate-400">—</span>
                    )}
                  </td>
                  <td className="px-3 py-3 font-mono text-xs text-slate-800">{row.syntheticOriginal}</td>
                  <td className="px-3 py-3 font-mono text-xs text-slate-800">{row.illustratedMasked}</td>
                  <td className="max-w-xs px-3 py-3 text-xs text-slate-600">{row.note}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-900">Strategy catalogue (from Policy Management)</h3>
        <p className="mt-1 text-xs text-slate-500">
          These descriptions match the strategies administrators can assign to MASK policies. Enforcement happens only
          on the backend when a query runs.
        </p>
        <ul className="mt-3 grid gap-3 sm:grid-cols-2">
          {STRATEGIES.filter((s) => !s.unavailableReason).map((s) => (
            <li key={s.name} className="rounded-lg border border-slate-100 bg-slate-50 p-3 text-sm">
              <p className="font-medium text-slate-900">{s.label}</p>
              <p className="text-xs text-slate-500">{s.name}</p>
              <p className="mt-1 text-xs text-slate-600">{s.description}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}
