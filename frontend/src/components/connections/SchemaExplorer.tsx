import { useMemo, useState } from 'react'
import { KeyRound, Link2, Search } from 'lucide-react'
import StatusBadge from '../ui/StatusBadge'
import { EmptyState, ErrorNotice, Spinner } from '../ui/Feedback'
import { useAsync } from '../../hooks/useAsync'
import { ApiError } from '../../lib/api'
import { getConnectionSchema, type ColumnSchema, type ForeignKeyInfo, type TableSchema } from '../../lib/connections'

const fkLabel = (fk: ForeignKeyInfo) =>
  `${fk.referred_schema ? `${fk.referred_schema}.` : ''}${fk.referred_table}(${fk.referred_columns.join(', ')})`

function ColumnRow({ column }: { column: ColumnSchema }) {
  return (
    <tr data-testid={`column-${column.name}`} className="border-t border-slate-100 align-top">
      <td className="whitespace-nowrap px-3 py-2 font-medium text-slate-900">{column.name}</td>
      <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-700">{column.original_type}</td>
      <td className="whitespace-nowrap px-3 py-2">
        <StatusBadge tone="indigo">{column.normalized_type}</StatusBadge>
      </td>
      <td className="whitespace-nowrap px-3 py-2 text-slate-700">{column.nullable ? 'Yes' : 'No'}</td>
      <td className="px-3 py-2">
        <div className="flex flex-wrap gap-1">
          {column.primary_key && (
            <StatusBadge tone="amber">
              PK{column.primary_key_position && column.primary_key_position > 1 ? ` #${column.primary_key_position}` : ''}
            </StatusBadge>
          )}
          {column.foreign_keys.map((fk, i) => (
            <StatusBadge key={`${fk.name ?? 'fk'}-${i}`} tone="green">
              FK → {fkLabel(fk)}
            </StatusBadge>
          ))}
          {!column.primary_key && column.foreign_keys.length === 0 && <span className="text-slate-400">—</span>}
        </div>
      </td>
    </tr>
  )
}

function TableDetail({ table }: { table: TableSchema }) {
  return (
    <div data-testid="table-detail">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="text-base font-semibold text-slate-900">
          {table.schema_name}.{table.table_name}
        </h4>
        <p className="text-xs text-slate-500">
          {table.columns.length} columns · primary key:{' '}
          {table.primary_keys.length ? table.primary_keys.join(', ') : 'none'}
        </p>
      </div>

      <div className="mt-3 overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Column</th>
              <th scope="col" className="px-3 py-2 font-medium">Declared type</th>
              <th scope="col" className="px-3 py-2 font-medium">Normalized</th>
              <th scope="col" className="px-3 py-2 font-medium">Nullable</th>
              <th scope="col" className="px-3 py-2 font-medium">Keys</th>
            </tr>
          </thead>
          <tbody>
            {table.columns.map((c) => (
              <ColumnRow key={c.name} column={c} />
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <section>
          <h5 className="flex items-center gap-1.5 text-sm font-semibold text-slate-800">
            <Link2 className="h-4 w-4" aria-hidden="true" /> Foreign keys
          </h5>
          {table.foreign_keys.length === 0 ? (
            <p className="mt-1 text-sm text-slate-500">None</p>
          ) : (
            <ul className="mt-1 space-y-1 text-sm text-slate-700">
              {table.foreign_keys.map((fk, i) => (
                <li key={`${fk.name ?? 'fk'}-${i}`}>
                  {fk.constrained_columns.join(', ')} → {fkLabel(fk)}
                </li>
              ))}
            </ul>
          )}
        </section>
        <section>
          <h5 className="flex items-center gap-1.5 text-sm font-semibold text-slate-800">
            <KeyRound className="h-4 w-4" aria-hidden="true" /> Indexes
          </h5>
          {table.indexes.length === 0 ? (
            <p className="mt-1 text-sm text-slate-500">None</p>
          ) : (
            <ul className="mt-1 space-y-1 text-sm text-slate-700">
              {table.indexes.map((ix, i) => (
                <li key={`${ix.name ?? 'ix'}-${i}`}>
                  <span className="font-medium">{ix.name ?? '(unnamed)'}</span> on {ix.columns.join(', ') || 'expression'}
                  {ix.unique ? ' · unique' : ''}
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  )
}

interface SchemaExplorerProps {
  connectionName: string
  onUnauthorized: (status: number) => void
}

/** Metadata only: tables, columns, types, keys and indexes. The API never returns row values. */
export default function SchemaExplorer({ connectionName, onUnauthorized }: SchemaExplorerProps) {
  const [schemaName, setSchemaName] = useState<string | undefined>(undefined)
  const [selectedTable, setSelectedTable] = useState<string | null>(null)
  const [filter, setFilter] = useState('')

  const [state, reload] = useAsync(
    async (signal) => {
      try {
        return await getConnectionSchema(connectionName, schemaName, signal)
      } catch (e) {
        if (e instanceof ApiError && (e.status === 401 || e.status === 403)) onUnauthorized(e.status)
        throw e
      }
    },
    `${connectionName}|${schemaName ?? ''}`,
  )

  const tables = useMemo(() => (state.status === 'success' ? state.data.tables : []), [state])
  const visible = useMemo(
    () => tables.filter((t) => t.table_name.toLowerCase().includes(filter.trim().toLowerCase())),
    [tables, filter],
  )
  const active = tables.find((t) => t.table_name === selectedTable) ?? null

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm" data-testid="schema-explorer">
      <h3 className="text-sm font-semibold text-slate-900">Schema explorer</h3>

      {state.status === 'loading' && (
        <div className="mt-3">
          <Spinner label="Loading schema…" />
        </div>
      )}

      {state.status === 'error' && (
        <div className="mt-3 space-y-2">
          <ErrorNotice title="Could not load the schema">{state.error.message}</ErrorNotice>
          <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}

      {state.status === 'success' && (
        <>
          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm text-slate-600">
            <span>
              <span className="font-medium text-slate-800">{state.data.database_name}</span> ·{' '}
              {state.data.database_type === 'sqlite' ? 'SQLite' : 'PostgreSQL'} · {state.data.table_count} tables
            </span>
            {state.data.available_schemas.length > 1 && (
              <label className="flex items-center gap-2">
                Schema
                <select
                  value={state.data.schema_name}
                  onChange={(e) => {
                    setSelectedTable(null)
                    setSchemaName(e.target.value)
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-sm"
                >
                  {state.data.available_schemas.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
          {state.data.truncated && (
            <p className="mt-2 text-xs text-amber-700">
              Showing the first {state.data.tables.length} of {state.data.table_count} tables.
            </p>
          )}

          {tables.length === 0 ? (
            <div className="mt-4">
              <EmptyState title="No tables found">This schema contains no tables visible to the MASKX reader.</EmptyState>
            </div>
          ) : (
            <div className="mt-4 grid gap-4 lg:grid-cols-[16rem_1fr]">
              <div>
                <label className="relative block">
                  <span className="sr-only">Filter tables</span>
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden="true" />
                  <input
                    type="search"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    placeholder="Filter tables"
                    className="w-full rounded-lg border border-slate-300 py-2 pl-8 pr-3 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500"
                  />
                </label>
                <ul className="mt-2 max-h-72 space-y-1 overflow-y-auto lg:max-h-[28rem]" aria-label="Tables">
                  {visible.map((t) => (
                    <li key={t.table_name}>
                      <button
                        type="button"
                        onClick={() => setSelectedTable(t.table_name)}
                        aria-pressed={t.table_name === selectedTable}
                        className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-sm ${
                          t.table_name === selectedTable
                            ? 'bg-brand-50 font-medium text-brand-700'
                            : 'text-slate-700 hover:bg-slate-50'
                        }`}
                      >
                        <span className="truncate">{t.table_name}</span>
                        <span className="ml-2 shrink-0 text-xs text-slate-400">{t.columns.length}</span>
                      </button>
                    </li>
                  ))}
                  {visible.length === 0 && <li className="px-3 py-2 text-sm text-slate-500">No matching tables.</li>}
                </ul>
              </div>
              <div className="min-w-0">
                {active ? (
                  <TableDetail table={active} />
                ) : (
                  <EmptyState title="Select a table">Choose a table to see its columns, keys and indexes.</EmptyState>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </section>
  )
}
