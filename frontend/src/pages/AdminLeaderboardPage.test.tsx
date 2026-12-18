import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import AdminLeaderboardPage from './AdminLeaderboardPage'

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      if (/\/api\/risk\/monitoring\/leaderboard/.test(url)) {
        return json(200, {
          items: [
            {
              user_id: 1,
              username: 'analyst_kavya',
              role: 'Analyst',
              risk_score: 12,
              risk_level: 'LOW',
              last_activity_at: '2026-12-14T10:00:00.000000Z',
              eligible_events: 2,
            },
          ],
          total: 1,
          page: 1,
          page_size: 10,
          total_pages: 1,
          scoring: { policy_version: 'risk-policy-v2', window_start: null, window_end: null, scoring_semantics: 1 },
        })
      }
      return json(404, { error: { code: 'not_found', message: 'No handler', request_id: 'r1' } })
    }),
  )
})
afterEach(() => vi.unstubAllGlobals())

describe('AdminLeaderboardPage', () => {
  it('reuses the Risk Monitoring leaderboard API and renders rows', async () => {
    render(
      <MemoryRouter>
        <AdminLeaderboardPage />
      </MemoryRouter>,
    )
    expect(screen.getByTestId('page-admin-leaderboard')).toBeInTheDocument()
    expect(await screen.findByTestId('leaderboard-row-analyst_kavya')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('leaderboard-table')).toBeInTheDocument())
    expect(screen.getByRole('link', { name: 'Risk Monitoring' })).toHaveAttribute('href', '/risk-monitoring')
  })
})
