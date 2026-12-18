import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AdminAccessContext } from '../hooks/adminAccess'
import { SessionContext } from '../hooks/session'
import DashboardPage from './DashboardPage'

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      if (/\/api\/health$/.test(url)) {
        return json(200, {
          status: 'ok',
          service: 'maskx',
          version: '0.1.0',
          environment: 'development',
          timestamp: '2026-12-17T12:00:00Z',
          databases: {
            metadata_sqlite: { configured: true, connectivity: 'not_tested' },
            target_sqlite: { configured: true, connectivity: 'not_tested' },
            target_postgresql: { configured: true, connectivity: 'not_tested' },
          },
        })
      }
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
        return json(200, {
          items: [
            {
              scan_id: '11111111-1111-4111-8111-111111111111',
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
            },
          ],
          total: 1,
          page: 1,
          page_size: 20,
        })
      }
      if (/\/api\/audit-logs\/stats/.test(url)) {
        return json(200, {
          total_executions: 10,
          successful_executions: 3,
          failed_executions: 7,
          total_masked_columns: 0,
          average_duration_ms: 99,
        })
      }
      if (/\/api\/audit-logs\?/.test(url)) {
        return json(200, {
          items: [
            {
              execution_id: 'exec-1',
              request_id: 'r1',
              occurred_at: '2026-12-14T18:26:49.000000Z',
              actor_id: 2,
              actor_username: 'analyst_kavya',
              actor_role: 'Analyst',
              connection_name: 'saffron_bank_sqlite',
              outcome: 'success',
              error_code: null,
              duration_ms: 200,
              row_count: 1,
              column_count: 1,
              masked_count: 0,
              risk_floor: null,
              risk_reason_code: null,
            },
          ],
          total: 1,
          page: 1,
          page_size: 5,
          total_pages: 1,
        })
      }
      if (/\/api\/risk\/monitoring\/overview/.test(url)) {
        return json(200, {
          generated_at: '2026-12-17T12:00:00Z',
          period: { start: '2026-12-16T12:00:00Z', end: '2026-12-17T12:00:00Z', range: '24h', bucket: 'hour' },
          scoring: { policy_version: 'risk-policy-v2', window_start: null, window_end: null, scoring_semantics: 1 },
          users: { total_monitored: 9, low: 9, medium: 0, high: 0, average_score: 0 },
          events: { total: 4, by_type: [], by_severity: [], activity: [] },
          high_risk_users: [],
          enforcement: { blocked: 0, refused: 0, full_mask: 0, recent_blocks: [] },
        })
      }
      return json(404, { error: { code: 'not_found', message: 'No handler', request_id: 'r1' } })
    }),
  )
})
afterEach(() => vi.unstubAllGlobals())

describe('DashboardPage', () => {
  it('shows real API metrics for an Admin and never invents placeholder dashes', async () => {
    render(
      <MemoryRouter>
        <SessionContext.Provider
          value={{
            session: { status: 'authenticated', user: { username: 'admin_anita', role: 'Admin' } },
            signOut: () => undefined,
          }}
        >
          <AdminAccessContext.Provider value={{ state: 'admin', recheck: () => undefined }}>
            <DashboardPage />
          </AdminAccessContext.Provider>
        </SessionContext.Provider>
      </MemoryRouter>,
    )

    expect(screen.getByTestId('page-dashboard')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('metric-connections-value')).toHaveTextContent('1'))
    expect(screen.getByTestId('metric-sensitive-value')).toHaveTextContent('48')
    expect(screen.getByTestId('metric-audit-ok-value')).toHaveTextContent('3')
    expect(screen.getByTestId('metric-risk-value')).toHaveTextContent('0')
    expect(screen.getByTestId('scan-chart-plot')).toBeInTheDocument()
    expect(screen.getByText('analyst_kavya')).toBeInTheDocument()
    expect(screen.queryByText('Not available yet')).not.toBeInTheDocument()
  })
})
