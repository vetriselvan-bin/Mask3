import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import SensitiveColumnsPage from './SensitiveColumnsPage'
import type { ColumnTag, ScanRun } from '../lib/scans'

const SCAN_ID = '11111111-1111-4111-8111-111111111111'

const scan = (): ScanRun => ({
  scan_id: SCAN_ID,
  connection_name: 'saffron_bank_sqlite',
  database_type: 'sqlite',
  schema_name: 'main',
  status: 'completed',
  started_by: 'admin_anita',
  sample_size: 100,
  started_at: '2026-12-13T10:00:00',
  completed_at: '2026-12-13T10:00:05',
  tables_total: 9,
  tables_scanned: 9,
  columns_scanned: 120,
  sensitive_columns_found: 48,
  high_confidence_count: 21,
  medium_confidence_count: 25,
  low_confidence_count: 2,
  review_required_count: 14,
  error_summary: null,
})

const tag = (): ColumnTag => ({
  id: 1,
  connection_name: 'saffron_bank_sqlite',
  database_type: 'sqlite',
  schema_name: 'main',
  table_name: 'customers',
  column_name: 'emailid',
  detected_type: 'EMAIL',
  classification: 'PII_HIGH',
  confidence_score: 99,
  confidence_level: 'HIGH',
  detection_reasons: ['Synthetic name match reason for tests.'],
  scan_id: SCAN_ID,
  is_active: true,
  created_at: '2026-12-13T10:00:05',
  updated_at: '2026-12-13T10:00:05',
})

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      if (/\/api\/connections$/.test(url)) {
        return json(200, {
          items: [
            {
              name: 'saffron_bank_sqlite',
              display_name: 'Saffron Bank (SQLite)',
              database_type: 'sqlite',
              host: null,
              port: null,
              database_name: 'saffron_bank',
              is_active: true,
              status: null,
            },
          ],
          total: 1,
        })
      }
      if (/\/api\/scans\?/.test(url)) {
        return json(200, { items: [scan()], total: 1, page: 1, page_size: 10 })
      }
      if (/\/api\/scans\/[0-9a-f-]{36}\/results/.test(url)) {
        expect(url).toContain('classification=PII_HIGH')
        return json(200, { items: [tag()], total: 1, page: 1, page_size: 25 })
      }
      return json(404, { error: { code: 'not_found', message: 'No handler', request_id: 'r1' } })
    }),
  )
})
afterEach(() => vi.unstubAllGlobals())

describe('SensitiveColumnsPage', () => {
  it('loads the latest completed scan results through the scanner API', async () => {
    render(
      <MemoryRouter>
        <SensitiveColumnsPage />
      </MemoryRouter>,
    )
    expect(screen.getByTestId('page-sensitive-columns')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('results-table')).toBeInTheDocument())
    expect(screen.getByTestId('row-customers.emailid')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'PII Scanner' })).toHaveAttribute('href', '/scanner')
  })
})
