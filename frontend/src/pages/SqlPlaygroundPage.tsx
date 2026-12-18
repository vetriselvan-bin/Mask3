import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Eraser, FileText, Play } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import StatusBadge from '../components/ui/StatusBadge'
import { EmptyState, ErrorNotice, Spinner } from '../components/ui/Feedback'
import AccessTokenPanel from '../components/connections/AccessTokenPanel'
import ParameterEditor from '../components/playground/ParameterEditor'
import QueryErrorNotice from '../components/playground/QueryErrorNotice'
import ResultsPanel from '../components/playground/ResultsPanel'
import SafetyInfo from '../components/playground/SafetyInfo'
import { useAsync } from '../hooks/useAsync'
import { ApiError } from '../lib/api'
import { listConnections, type ConnectionSummary } from '../lib/connections'
import {
  EXAMPLE_SQL,
  MAX_SQL_CHARS,
  describeQueryError,
  executeQuery,
  type QueryFailure,
  type QueryResult,
} from '../lib/query'
import { buildParameters, type ParameterEntry, type ParameterMode } from '../lib/queryParams'

function ConnectionIndicator({ connection }: { connection: ConnectionSummary | null }) {
  if (!connection) return <StatusBadge testId="connection-status">No connection selected</StatusBadge>
  const s = connection.status
  if (!s) return <StatusBadge testId="connection-status">Not tested yet</StatusBadge>
  return s.ok ? (
    <StatusBadge tone="green" testId="connection-status">Last check: connected</StatusBadge>
  ) : (
    <StatusBadge tone="red" testId="connection-status">Last check: unreachable</StatusBadge>
  )
}

export default function SqlPlaygroundPage() {
  const [connections, reloadConnections] = useAsync((signal) => listConnections(signal), 'connections')
  const [chosen, setChosen] = useState('')
  const [sql, setSql] = useState('')
  const [mode, setMode] = useState<ParameterMode>('none')
  const [entries, setEntries] = useState<ParameterEntry[]>([])
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<QueryResult | null>(null)
  const [failure, setFailure] = useState<QueryFailure | null>(null)
  const [inputError, setInputError] = useState<string | null>(null)

  const busy = useRef(false) // a synchronous guard: two quick submissions can never start two requests
  const controllerRef = useRef<AbortController | null>(null)
  useEffect(() => () => controllerRef.current?.abort(), []) // leaving the page cancels an in-flight request

  const items = connections.status === 'success' ? connections.data.items : []
  const selected = items.find((c) => c.name === chosen) ?? null
  const listUnauthorized = connections.status === 'error' && connections.error instanceof ApiError && connections.error.status === 401

  const clearOutput = () => {
    setResult(null)
    setFailure(null)
    setInputError(null)
  }

  const onExecute = async (e?: FormEvent) => {
    e?.preventDefault()
    if (busy.current) return
    if (!selected) return setInputError('Select a connection first.')
    if (sql.trim() === '') return setInputError('Enter a SELECT statement to run.')
    const built = buildParameters(mode, entries)
    if (!built.ok) return setInputError(built.error)

    busy.current = true
    clearOutput() // a stale result is never left on screen next to a new (or failed) execution
    setRunning(true)
    const controller = new AbortController()
    controllerRef.current = controller
    try {
      const outcome = await executeQuery(selected.name, sql, built.value, controller.signal)
      if (!controller.signal.aborted) setResult(outcome)
    } catch (err) {
      if (!controller.signal.aborted) setFailure(describeQueryError(err))
    } finally {
      busy.current = false
      if (!controller.signal.aborted) setRunning(false)
    }
  }

  const onClear = () => {
    if (busy.current) return
    setSql('')
    setMode('none')
    setEntries([])
    clearOutput()
  }

  const tokenSaved = () => {
    clearOutput()
    reloadConnections()
  }

  const disabled = running

  return (
    <div data-testid="page-sql-playground" className="space-y-6">
      <PageHeader
        title="SQL Playground"
        description="Execute SQL securely with policy-based dynamic masking."
        actions={<ConnectionIndicator connection={selected} />}
      />

      {(listUnauthorized || failure?.kind === 'auth') && (
        <AccessTokenPanel
          reason={
            failure?.kind === 'auth'
              ? 'Your session is missing or has expired. Sign in again, then run the query again.'
              : 'The backend requires authentication to list connections.'
          }
          onSaved={tokenSaved}
        />
      )}

      <SafetyInfo />

      {connections.status === 'loading' && <Spinner label="Loading connections…" />}
      {connections.status === 'error' && !listUnauthorized && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load connections">{connections.error.message}</ErrorNotice>
          <button type="button" onClick={reloadConnections} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {connections.status === 'success' && items.length === 0 && (
        <EmptyState title="No connections registered">Ask an administrator to register a database connection.</EmptyState>
      )}

      {connections.status === 'success' && items.length > 0 && (
        <form onSubmit={(e) => void onExecute(e)} className="space-y-4" data-testid="query-form" aria-busy={running}>
          <label className="block text-sm font-medium text-slate-700">
            Connection
            <select
              aria-label="Connection"
              value={chosen}
              disabled={disabled}
              onChange={(e) => {
                setChosen(e.target.value)
                clearOutput() // results belong to the connection they were produced on
              }}
              className="mt-1 block w-full max-w-md rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500"
            >
              <option value="">Select a connection…</option>
              {items.map((c) => (
                <option key={c.name} value={c.name}>
                  {c.display_name}
                </option>
              ))}
            </select>
          </label>

          <div>
            <div className="flex items-center justify-between">
              <label htmlFor="sql-editor" className="text-sm font-medium text-slate-700">
                SQL
              </label>
              <span className="text-xs text-slate-500" data-testid="sql-length">
                {sql.length} / {MAX_SQL_CHARS}
              </span>
            </div>
            <textarea
              id="sql-editor"
              aria-label="SQL editor"
              value={sql}
              disabled={disabled}
              maxLength={MAX_SQL_CHARS}
              rows={8}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
              placeholder={EXAMPLE_SQL}
              onChange={(e) => setSql(e.target.value)}
              onKeyDown={(e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') void onExecute()
              }}
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-slate-900 p-3 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-brand-500 disabled:opacity-70"
            />
          </div>

          <ParameterEditor
            mode={mode}
            entries={entries}
            disabled={disabled}
            onModeChange={(m) => {
              setMode(m)
              setEntries([])
            }}
            onEntriesChange={setEntries}
          />

          {inputError && (
            <p role="alert" className="text-sm text-red-700" data-testid="input-error">
              {inputError}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              {running ? 'Executing…' : 'Execute'}
            </button>
            <button
              type="button"
              onClick={onClear}
              disabled={running}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <Eraser className="h-4 w-4" aria-hidden="true" />
              Clear
            </button>
            <button
              type="button"
              onClick={() => setSql(EXAMPLE_SQL)}
              disabled={running}
              className="inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium text-brand-700 hover:underline disabled:opacity-50"
            >
              <FileText className="h-4 w-4" aria-hidden="true" />
              Insert example
            </button>
            <span className="text-xs text-slate-500">Ctrl+Enter also runs the query.</span>
          </div>
        </form>
      )}

      {running && <Spinner label="Running the query…" />}
      {failure && failure.kind !== 'auth' && <QueryErrorNotice failure={failure} />}
      {result && <ResultsPanel result={result} />}
      {!running && !result && !failure && connections.status === 'success' && items.length > 0 && (
        <EmptyState title="No results yet">Choose a connection, enter a SELECT statement and press Execute.</EmptyState>
      )}
    </div>
  )
}
