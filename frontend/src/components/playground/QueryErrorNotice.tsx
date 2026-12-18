import type { QueryFailure } from '../../lib/query'
import { ErrorNotice } from '../ui/Feedback'

/** A sanitised failure: a fixed title and sentence, optional field problems and correlation ids. No stack, SQL or data. */
export default function QueryErrorNotice({ failure }: { failure: QueryFailure }) {
  return (
    <div data-testid="query-error" data-kind={failure.kind}>
      <ErrorNotice title={failure.title}>
        <p>{failure.message}</p>
        {failure.fields.length > 0 && (
          <ul className="mt-1 list-disc pl-5 text-xs">
            {failure.fields.map((f) => (
              <li key={f}>{f}</li>
            ))}
          </ul>
        )}
        {(failure.executionId || failure.requestId) && (
          <p className="mt-1 text-xs text-red-700">
            {failure.executionId && <>Execution ID: <code>{failure.executionId}</code> </>}
            {failure.requestId && <>Request ID: <code>{failure.requestId}</code></>}
          </p>
        )}
      </ErrorNotice>
    </div>
  )
}
