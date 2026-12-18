import { Database, FileDigit, Loader2, Network, PlugZap, Table2 } from 'lucide-react'
import StatusBadge from '../ui/StatusBadge'
import { ErrorNotice, SuccessNotice } from '../ui/Feedback'
import type { ConnectionSummary, ConnectionTestResult } from '../../lib/connections'

export type TestOutcome = { kind: 'result'; result: ConnectionTestResult } | { kind: 'error'; message: string }

interface ConnectionCardProps {
  connection: ConnectionSummary
  selected: boolean
  testing: boolean
  outcome: TestOutcome | undefined
  onTest: () => void
  onSelect: () => void
}

function statusBadge(connection: ConnectionSummary, outcome: TestOutcome | undefined) {
  if (outcome?.kind === 'result') {
    return outcome.result.ok ? (
      <StatusBadge tone="green" testId="status-badge">Connected</StatusBadge>
    ) : (
      <StatusBadge tone="red" testId="status-badge">Failed</StatusBadge>
    )
  }
  if (connection.status) {
    return connection.status.ok ? (
      <StatusBadge tone="green" testId="status-badge">Connected</StatusBadge>
    ) : (
      <StatusBadge tone="red" testId="status-badge">Failed</StatusBadge>
    )
  }
  return <StatusBadge testId="status-badge">Not tested</StatusBadge>
}

export default function ConnectionCard({ connection, selected, testing, outcome, onTest, onSelect }: ConnectionCardProps) {
  const isSqlite = connection.database_type === 'sqlite'
  return (
    <article
      data-testid={`connection-${connection.name}`}
      className={`rounded-xl border bg-white p-5 shadow-sm ${selected ? 'border-brand-500 ring-1 ring-brand-500' : 'border-slate-200'}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="truncate text-base font-semibold text-slate-900">{connection.display_name}</h3>
          <p className="truncate text-xs text-slate-500">{connection.name}</p>
        </div>
        {statusBadge(connection, outcome)}
      </div>

      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-3 gap-y-2 text-sm">
        <dt className="flex items-center gap-1.5 text-slate-500">
          <Database className="h-4 w-4" aria-hidden="true" /> Type
        </dt>
        <dd className="font-medium text-slate-800">{isSqlite ? 'SQLite (read-only file)' : 'PostgreSQL'}</dd>
        <dt className="flex items-center gap-1.5 text-slate-500">
          <FileDigit className="h-4 w-4" aria-hidden="true" /> Database
        </dt>
        <dd className="break-all font-medium text-slate-800">{connection.database_name}</dd>
        {connection.host && (
          <>
            <dt className="flex items-center gap-1.5 text-slate-500">
              <Network className="h-4 w-4" aria-hidden="true" /> Host
            </dt>
            <dd className="break-all font-medium text-slate-800">
              {connection.host}
              {connection.port ? `:${connection.port}` : ''}
            </dd>
          </>
        )}
      </dl>

      <div className="mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={onTest}
          disabled={testing}
          className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-3 py-2 text-sm font-medium text-white hover:bg-brand-700 disabled:opacity-60"
        >
          {testing ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <PlugZap className="h-4 w-4" aria-hidden="true" />}
          {testing ? 'Testing…' : 'Test connection'}
        </button>
        <button
          type="button"
          onClick={onSelect}
          aria-pressed={selected}
          className={`inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-sm font-medium ${
            selected ? 'border-brand-500 bg-brand-50 text-brand-700' : 'border-slate-300 text-slate-700 hover:bg-slate-50'
          }`}
        >
          <Table2 className="h-4 w-4" aria-hidden="true" />
          {selected ? 'Exploring schema' : 'Explore schema'}
        </button>
      </div>

      <div className="mt-3" aria-live="polite">
        {outcome?.kind === 'result' && outcome.result.ok && (
          <SuccessNotice>
            <p>{outcome.result.message}</p>
            <p className="mt-0.5 text-xs">
              {outcome.result.database_type === 'sqlite' ? 'SQLite' : 'PostgreSQL'}
              {outcome.result.server_version ? ` ${outcome.result.server_version}` : ''} ·{' '}
              {outcome.result.read_only ? 'read-only' : 'read-write'} · {Math.round(outcome.result.response_time_ms)} ms
            </p>
          </SuccessNotice>
        )}
        {outcome?.kind === 'result' && !outcome.result.ok && (
          <ErrorNotice title="Connection test failed">
            <p>{outcome.result.message}</p>
            <p className="mt-0.5 text-xs">
              {outcome.result.error_category?.replace(/_/g, ' ')} · {Math.round(outcome.result.response_time_ms)} ms
            </p>
          </ErrorNotice>
        )}
        {outcome?.kind === 'error' && <ErrorNotice title="Could not run the test">{outcome.message}</ErrorNotice>}
        {!outcome && connection.status && (
          <p className="text-xs text-slate-500">
            Last test {connection.status.ok ? 'succeeded' : 'failed'} at{' '}
            {new Date(connection.status.tested_at).toLocaleTimeString()} ({Math.round(connection.status.response_time_ms)} ms)
          </p>
        )}
      </div>
    </article>
  )
}
