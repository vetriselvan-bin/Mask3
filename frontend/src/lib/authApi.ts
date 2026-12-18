import { apiGet, apiPostJson, LOGIN_PATH } from './api'

// Mirrors backend/app/schemas/auth.py. The password is sent once, in the POST body, over the Vite /api proxy; it is never
// stored (not even in component state after submit), logged or put in a URL. The token that comes back is only handed to
// lib/auth.ts (sessionStorage).

export interface LoginResponse {
  access_token: string
  token_type: 'bearer'
  expires_in: number
}

export interface CurrentUserInfo {
  username: string
  role: string
}

export const login = (username: string, password: string, signal?: AbortSignal) =>
  apiPostJson<LoginResponse>(LOGIN_PATH, { username, password }, signal)

export const getMe = (signal?: AbortSignal) => apiGet<CurrentUserInfo>('/api/auth/me', signal)
