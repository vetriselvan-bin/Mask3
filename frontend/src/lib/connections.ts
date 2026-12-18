import { apiGet, apiPost } from './api'

// Mirrors backend/app/schemas/connections.py and schemas/database.py. Structure and status only: no row data.

export type DatabaseType = 'sqlite' | 'postgresql'
export type NormalizedType =
  | 'INTEGER'
  | 'BIGINT'
  | 'FLOAT'
  | 'DECIMAL'
  | 'BOOLEAN'
  | 'DATE'
  | 'TIMESTAMP'
  | 'TEXT'
  | 'JSON'
  | 'BINARY'
  | 'UNKNOWN'
export type TestErrorCategory = 'connection_failed' | 'safety_check_failed' | 'configuration_error' | 'internal_error'

export interface KnownConnectionStatus {
  ok: boolean
  tested_at: string
  response_time_ms: number
  error_category: TestErrorCategory | null
}

export interface ConnectionSummary {
  name: string
  display_name: string
  database_type: DatabaseType
  host: string | null
  port: number | null
  database_name: string
  is_active: boolean
  status: KnownConnectionStatus | null
}

export interface ConnectionList {
  items: ConnectionSummary[]
  total: number
}

export interface ConnectionTestResult {
  name: string
  ok: boolean
  database_type: DatabaseType | null
  database_name: string | null
  server_version: string | null
  read_only: boolean | null
  error_category: TestErrorCategory | null
  message: string
  response_time_ms: number
  tested_at: string
}

export interface ForeignKeyInfo {
  name: string | null
  constrained_columns: string[]
  referred_schema: string | null
  referred_table: string
  referred_columns: string[]
}

export interface IndexInfo {
  name: string | null
  columns: string[]
  unique: boolean
  includes_expression: boolean
  source: string
}

export interface ColumnSchema {
  name: string
  original_type: string
  normalized_type: NormalizedType
  nullable: boolean
  primary_key: boolean
  primary_key_position: number | null
  default: string | null
  length: number | null
  precision: number | null
  scale: number | null
  foreign_keys: ForeignKeyInfo[]
  indexes: string[]
}

export interface TableSchema {
  database_name: string
  database_type: DatabaseType
  schema_name: string
  table_name: string
  columns: ColumnSchema[]
  primary_keys: string[]
  foreign_keys: ForeignKeyInfo[]
  indexes: IndexInfo[]
}

export interface ConnectionSchema {
  connection: string
  database_name: string
  database_type: DatabaseType
  schema_name: string
  available_schemas: string[]
  table_count: number
  truncated: boolean
  tables: TableSchema[]
}

// Connection names come from the backend list and are URL-encoded; the backend validates them again.
const enc = encodeURIComponent

export const listConnections = (signal?: AbortSignal) => apiGet<ConnectionList>('/api/connections', signal)

export const testConnection = (name: string, signal?: AbortSignal) =>
  apiPost<ConnectionTestResult>(`/api/connections/${enc(name)}/test`, signal)

export const getConnectionSchema = (name: string, schema?: string, signal?: AbortSignal) =>
  apiGet<ConnectionSchema>(
    `/api/connections/${enc(name)}/schema${schema ? `?schema=${enc(schema)}` : ''}`,
    signal,
  )
