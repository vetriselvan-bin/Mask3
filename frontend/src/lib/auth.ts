// The browser only CARRIES a bearer token issued by the backend; every permission decision is made server-side.
// The token lives in sessionStorage (cleared when the tab closes), never in localStorage, URLs or the bundle.
// Components that care (header, route guards) subscribe to changes so a sign-in, sign-out or an invalidated token is
// reflected everywhere at once.

const KEY = 'maskx.access_token'

type Listener = () => void
const listeners = new Set<Listener>()
let version = 0

function changed(): void {
  version += 1
  for (const listener of [...listeners]) listener()
}

/** Subscribe to token changes (sign-in, sign-out, invalidation). Returns the unsubscribe function. */
export function subscribeToAccessToken(listener: Listener): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

/** Increases on every change; lets hooks re-run without ever reading or keying on the token itself. */
export function getAccessTokenVersion(): number {
  return version
}

export function getAccessToken(): string | null {
  try {
    return window.sessionStorage.getItem(KEY)
  } catch {
    return null
  }
}

export function setAccessToken(token: string): void {
  window.sessionStorage.setItem(KEY, token.trim())
  changed()
}

export function clearAccessToken(): void {
  try {
    window.sessionStorage.removeItem(KEY)
  } catch {
    /* storage unavailable: nothing to clear */
  }
  changed()
}
