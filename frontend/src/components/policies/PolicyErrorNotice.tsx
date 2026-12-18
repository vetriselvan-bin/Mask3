import type { ReactNode } from 'react'
import { ErrorNotice } from '../ui/Feedback'
import type { DescribedError } from '../../lib/policyErrors'

/** One place that renders a described API error: the backend's fixed message plus any rule messages. */
export default function PolicyErrorNotice({ error, children }: { error: DescribedError; children?: ReactNode }) {
  const extra = [...new Set([...Object.values(error.fieldErrors), ...error.details])].filter((m) => m !== error.message)
  return (
    <div data-testid="policy-error" data-kind={error.kind}>
      <ErrorNotice title={error.title}>
        <p>{error.message}</p>
        {extra.length > 0 && (
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            {extra.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
        )}
        {children && <div className="mt-2">{children}</div>}
      </ErrorNotice>
    </div>
  )
}
