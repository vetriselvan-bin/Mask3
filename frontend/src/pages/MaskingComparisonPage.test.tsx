import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import MaskingComparisonPage from './MaskingComparisonPage'

describe('MaskingComparisonPage', () => {
  it('shows a synthetic disclaimer and catalogue strategies without pretending to query a database', () => {
    render(
      <MemoryRouter>
        <MaskingComparisonPage />
      </MemoryRouter>,
    )
    expect(screen.getByTestId('page-masking-comparison')).toBeInTheDocument()
    expect(screen.getByTestId('synthetic-disclaimer')).toHaveTextContent('Synthetic demonstration only')
    expect(screen.getByTestId('masking-demo-table')).toBeInTheDocument()
    expect(screen.getByText('demo.user@example.com')).toBeInTheDocument()
    expect(screen.getByTestId('mask-demo-aadhaar')).toHaveTextContent('FULL_MASK')
    expect(screen.getAllByText('Full mask').length).toBeGreaterThan(0)
    expect(screen.getByRole('link', { name: 'SQL Playground' })).toHaveAttribute('href', '/sql-playground')
  })
})
