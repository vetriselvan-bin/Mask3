import { apiGet, apiPostJson } from './api'
import type { DatabaseType } from './connections'

// Mirrors backend/app/schemas/scans.py. Column coordinates, labels, scores and value-free reasons only:
// the API has no field that could carry a sampled value.

export type ScanStatus = 'running' | 'completed' | 'failed'
export type Classification = 'PII_HIGH' | 'FINANCIAL_CONFIDENTIAL' | 'NON_SENSITIVE' | 'REVIEW_REQUIRED'
export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW'

export const DETECTED_TYPES = [
  'PERSON_NAME',
  'EMAIL',
  'MOBILE_NUMBER',
  'PHONE_NUMBER',
  'AADHAAR',
  'PAN',
  'SSN',
  'DATE_OF_BIRTH',
  'ADDRESS',
  'PINCODE',
  'PASSPORT',
  'BANK_ACCOUNT_NUMBER',
  'IFSC',
  'CARD_NUMBER',
  'CVV',
  'TRANSACTION_REFERENCE',
  'BANK_BALANCE',
  'CREDIT_LIMIT',
  'INCOME',
  'LOAN_AMOUNT',
  'FINANCIAL_INFORMATION',
  'FREE_TEXT',
] as const

export const CLASSIFICATIONS: Classification[] = ['PII_HIGH', 'FINANCIAL_CONFIDENTIAL', 'REVIEW_REQUIRED', 'NON_SENSITIVE']
export const CONFIDENCE_LEVELS: ConfidenceLevel[] = ['HIGH', 'MEDIUM', 'LOW']
export const CLASSIFICATION_LABEL: Record<Classification, string> = {
  PII_HIGH: 'PII (high)',
  FINANCIAL_CONFIDENTIAL: 'Financial confidential',
  REVIEW_REQUIRED: 'Review required',
  NON_SENSITIVE: 'Non-sensitive',
}

export const typeLabel = (t: string) =>
  t === 'NONE' ? '-' : t.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase())

export const DEFAULT_SAMPLE_SIZE = 100
export const MAX_SAMPLE_SIZE = 500

export interface ScanRun {
  scan_id: string
  connection_name: string
  database_type: DatabaseType
  schema_name: string
  status: ScanStatus
  started_by: string | null
  sample_size: number
  started_at: string
  completed_at: string | null
  tables_total: number | null
  tables_scanned: number
  columns_scanned: number
  sensitive_columns_found: number
  high_confidence_count: number
  medium_confidence_count: number
  low_confidence_count: number
  review_required_count: number
  error_summary: string | null
}

export interface ScanList {
  items: ScanRun[]
  total: number
  page: number
  page_size: number
}

export interface ColumnTag {
  id: number
  connection_name: string
  database_type: string
  schema_name: string
  table_name: string
  column_name: string
  detected_type: string
  classification: Classification
  confidence_score: number
  confidence_level: ConfidenceLevel
  detection_reasons: string[]
  scan_id: string
  is_active: boolean
  created_at: string
  updated_at: string
}

export interface ColumnTagList {
  items: ColumnTag[]
  total: number
  page: number
  page_size: number
}

export interface ResultFilters {
  classification?: Classification | ''
  detected_type?: string
  confidence_level?: ConfidenceLevel | ''
  table?: string
  page?: number
  page_size?: number
}

const enc = encodeURIComponent

/** The metadata database stores naive UTC timestamps; show them in the viewer's local time. */
export function formatTimestamp(value: string | null): string {
  if (!value) return '-'
  const iso = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) ? value : `${value}Z`
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleString()
}

/** Only non-empty filters are sent. Values are encoded; the backend validates every one of them again. */
function query(params: Record<string, string | number | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${enc(k)}=${enc(String(v))}`)
  return parts.length ? `?${parts.join('&')}` : ''
}

export const startScan = (connection: string, sampleSize?: number, signal?: AbortSignal) =>
  apiPostJson<ScanRun>(
    `/api/scans/${enc(connection)}`,
    sampleSize === undefined ? {} : { sample_size: sampleSize },
    signal,
  )

export const listScans = (connection?: string, page = 1, pageSize = 10, signal?: AbortSignal) =>
  apiGet<ScanList>(`/api/scans${query({ connection, page, page_size: pageSize })}`, signal)

export const getScan = (scanId: string, signal?: AbortSignal) => apiGet<ScanRun>(`/api/scans/${enc(scanId)}`, signal)

export const getScanResults = (scanId: string, f: ResultFilters = {}, signal?: AbortSignal) =>
  apiGet<ColumnTagList>(
    `/api/scans/${enc(scanId)}/results${query({
      classification: f.classification,
      detected_type: f.detected_type,
      confidence_level: f.confidence_level,
      table: f.table?.trim(),
      page: f.page ?? 1,
      page_size: f.page_size ?? 50,
    })}`,
    signal,
  )
