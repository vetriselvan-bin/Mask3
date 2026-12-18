import { clearAccessToken, getAccessToken } from './auth'

const BASE = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '')

export const LOGIN_PATH = '/api/auth/login'

export interface ApiErrorDetail {
  loc: (string | number)[]
  msg: string
}

export class ApiError extends Error {
  status: number
  code: string | null
  /** Field-level problems from a 422 (location + fixed message; the backend never echoes submitted values). */
  details: ApiErrorDetail[]
  /** Correlation ids from the error envelope (never SQL or data): equest_id, and details.execution_id for queries. */
  requestId: string | null = null
  executionId: string | null = null
  /** From the Retry-After header of a 429 (throttled sign-in), capped; null otherwise. */
  retryAfterSeconds: number | null = null
  constructor(message: string, status: number, code: string | null = null, details: ApiErrorDetail[] = []) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

function parseDetails(value: unknown): ApiErrorDetail[] {
  if (!Array.isArray(value)) return []
  const out: ApiErrorDetail[] = []
  for (const item of value.slice(0, 50)) {
    const msg = (item as { msg?: unknown } | null)?.msg
    if (typeof msg !== 'string' || !msg) continue
    const rawLoc = (item as { loc?: unknown }).loc
    const loc = Array.isArray(rawLoc) ? rawLoc.filter((p): p is string | number => typeof p === 'string' || typeof p === 'number') : []
    out.push({ loc, msg })
  }
  return out
}

/** The backend returns { error: { code, message } } with fixed, sanitised messages; anything else is ignored. */
async function toApiError(res: Response): Promise<ApiError> {
  let message = `Request failed (${res.status})`
  let code: string | null = null
  let details: ApiErrorDetail[] = []
  let requestId: string | null = null
  let executionId: string | null = null
  try {
    const body: unknown = await res.json()
    const error = (body as { error?: { code?: unknown; message?: unknown; details?: unknown; request_id?: unknown } } | null)
      ?.error
    if (typeof error?.message === 'string' && error.message) message = error.message
    if (typeof error?.code === 'string') code = error.code
    details = parseDetails(error?.details)
    if (typeof error?.request_id === 'string') requestId = error.request_id.slice(0, 64)
    const execId = (error?.details as { execution_id?: unknown } | null | undefined)?.execution_id
    if (typeof execId === 'string' && /^[0-9a-f]{16}$/.test(execId)) executionId = execId
  } catch {
    /* non-JSON error body: keep the generic message */
  }
  const apiError = new ApiError(message, res.status, code, details)
  apiError.requestId = requestId
  apiError.executionId = executionId
  const retryAfter = Number(res.headers.get('Retry-After'))
  if (res.status === 429 && Number.isFinite(retryAfter) && retryAfter > 0) apiError.retryAfterSeconds = Math.min(retryAfter, 86_400)
  return apiError
}

async function request<T>(method: 'GET' | 'POST' | 'PATCH' | 'PUT', path: string, signal?: AbortSignal, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const token = getAccessToken()
  if (token) headers.Authorization = `Bearer ${token}`
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    signal,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  })
  if (!res.ok) {
    // The backend no longer accepts this token (expired, user deactivated, bad signature): forget it, so every part of
    // the UI falls back to the sign-in form. Only if it is still the token that was sent (a newer sign-in is kept), and
    // never for the login call itself (a wrong password is not an invalid session).
    if (res.status === 401 && token && path !== LOGIN_PATH && getAccessToken() === token) clearAccessToken()
    throw await toApiError(res)
  }
  return (await res.json()) as T
}

export const apiGet = <T>(path: string, signal?: AbortSignal) => request<T>('GET', path, signal)
export const apiPost = <T>(path: string, signal?: AbortSignal) => request<T>('POST', path, signal)
export const apiPostJson = <T>(path: string, body: unknown, signal?: AbortSignal) =>
  request<T>('POST', path, signal, body)
export const apiPatchJson = <T>(path: string, body: unknown, signal?: AbortSignal) =>
  request<T>('PATCH', path, signal, body)
export const apiPutJson = <T>(path: string, body: unknown, signal?: AbortSignal) =>
  request<T>('PUT', path, signal, body)

export interface HealthResponse {
  status: 'ok'
  service: string
  version: string
  environment: string
  timestamp: string
  databases: Record<string, { configured: boolean; connectivity: 'not_tested' }>
}

export const getHealth = (signal?: AbortSignal) => apiGet<HealthResponse>('/api/health', signal)
