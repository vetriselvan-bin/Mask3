import { ApiError } from './api'

export type ErrorKind =
  | 'unauthenticated'
  | 'forbidden'
  | 'not_found'
  | 'version_conflict'
  | 'conflict'
  | 'validation'
  | 'unavailable'
  | 'network'
  | 'other'

export interface DescribedError {
  kind: ErrorKind
  title: string
  /** The backend's fixed, sanitised message (never a stack trace, SQL or a submitted value). */
  message: string
  /** Other field-level / rule messages the backend reported. */
  details: string[]
  /** Messages the backend tied to a request field (422), keyed by the field name. */
  fieldErrors: Record<string, string>
}

/** Turns anything a policy call can throw into text an administrator can act on. */
export function describeError(e: unknown): DescribedError {
  if (!(e instanceof ApiError)) {
    return {
      kind: 'network',
      title: 'The API could not be reached',
      message: 'Check that the MASKX backend is running and try again.',
      details: [],
      fieldErrors: {},
    }
  }
  const fieldErrors: Record<string, string> = {}
  const details: string[] = []
  for (const d of e.details) {
    const field = d.loc[0] === 'body' && typeof d.loc[1] === 'string' ? d.loc[1] : null
    if (field && !fieldErrors[field]) fieldErrors[field] = d.msg
    else if (!details.includes(d.msg)) details.push(d.msg)
  }
  const base = { message: e.message, details, fieldErrors }
  switch (e.status) {
    case 401:
      return { ...base, kind: 'unauthenticated', title: 'Sign-in required' }
    case 403:
      return { ...base, kind: 'forbidden', title: 'Admin access required' }
    case 404:
      return { ...base, kind: 'not_found', title: 'Policy not found' }
    case 409:
      return e.code === 'policy_version_conflict'
        ? { ...base, kind: 'version_conflict', title: 'This policy was changed by someone else' }
        : { ...base, kind: 'conflict', title: 'The request conflicts with the current state' }
    case 422:
      return { ...base, kind: 'validation', title: 'The policy was not accepted' }
    case 503:
      return {
        ...base,
        kind: 'unavailable',
        title: e.code === 'hmac_not_configured' ? 'HASH_MASK is not available yet' : 'The policy service is unavailable',
      }
    default:
      return { ...base, kind: 'other', title: 'The request failed' }
  }
}
