import { useState } from 'react'
import { RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import { EmptyState, ErrorNotice, Spinner } from '../components/ui/Feedback'
import AccessTokenPanel from '../components/connections/AccessTokenPanel'
import ConnectionCard, { type TestOutcome } from '../components/connections/ConnectionCard'
import SchemaExplorer from '../components/connections/SchemaExplorer'
import { useAsync } from '../hooks/useAsync'
import { ApiError } from '../lib/api'
import { listConnections, testConnection } from '../lib/connections'

export default function DatabaseConnectionsPage() {
  const [connections, reload] = useAsync((signal) => listConnections(signal), 'connections')
  const [selected, setSelected] = useState<string | null>(null)
  const [testing, setTesting] = useState<Set<string>>(new Set())
  const [outcomes, setOutcomes] = useState<Record<string, TestOutcome>>({})
  const [signInRequired, setSignInRequired] = useState(false)
  const [epoch, setEpoch] = useState(0)

  const listUnauthorized =
    connections.status === 'error' && connections.error instanceof ApiError && connections.error.status === 401

  const runTest = async (name: string) => {
    setTesting((s) => new Set(s).add(name))
    try {
      const result = await testConnection(name)
      setOutcomes((o) => ({ ...o, [name]: { kind: 'result', result } }))
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setSignInRequired(true)
      const message = e instanceof Error ? e.message : 'The test could not be run.'
      setOutcomes((o) => ({ ...o, [name]: { kind: 'error', message } }))
    } finally {
      setTesting((s) => {
        const next = new Set(s)
        next.delete(name)
        return next
      })
    }
  }

  const tokenSaved = () => {
    setSignInRequired(false)
    setOutcomes({})
    setEpoch((n) => n + 1)
    reload()
  }

  return (
    <div data-testid="page-database-connections" className="space-y-6">
      <PageHeader
        title="Database Connections"
        description="Registered target databases. Only structure (tables, columns, keys, types) is shown here; no banking records are ever displayed."
        actions={
          <button
            type="button"
            onClick={reload}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {(listUnauthorized || signInRequired) && (
        <AccessTokenPanel
          reason={
            listUnauthorized
              ? 'The backend requires authentication to list connections.'
              : 'Your session is missing or has expired. Sign in again to continue.'
          }
          onSaved={tokenSaved}
        />
      )}

      {connections.status === 'loading' && <Spinner label="Loading connections…" />}

      {connections.status === 'error' && !listUnauthorized && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load connections">{connections.error.message}</ErrorNotice>
          <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}

      {connections.status === 'success' && connections.data.items.length === 0 && (
        <EmptyState title="No connections registered">
          Initialise the metadata database (scripts/init_meta_db.py) to register the target databases.
        </EmptyState>
      )}

      {connections.status === 'success' && connections.data.items.length > 0 && (
        <div className="grid gap-4 md:grid-cols-2" data-testid="connection-list">
          {connections.data.items.map((c) => (
            <ConnectionCard
              key={c.name}
              connection={c}
              selected={selected === c.name}
              testing={testing.has(c.name)}
              outcome={outcomes[c.name]}
              onTest={() => void runTest(c.name)}
              onSelect={() => setSelected(c.name)}
            />
          ))}
        </div>
      )}

      {selected && connections.status === 'success' && (
        <SchemaExplorer key={`${selected}-${epoch}`} connectionName={selected} onUnauthorized={(s) => s === 401 && setSignInRequired(true)} />
      )}
    </div>
  )
}
