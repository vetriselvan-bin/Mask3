import { useCallback, useEffect, useEffectEvent, useState } from 'react'

export type AsyncState<T> =
  | { status: 'idle' }
  | { status: 'loading' }
  | { status: 'success'; data: T }
  | { status: 'error'; error: Error }

type Settled<T> = { status: 'success'; data: T } | { status: 'error'; error: Error }

/**
 * Runs `loader` whenever `key` changes (or `reload()` is called). `key === null` keeps the state idle.
 * The loading state is DERIVED (no result recorded yet for the current request), so nothing is set synchronously
 * inside the effect, and stale responses from an aborted request can never overwrite a newer one.
 */
export function useAsync<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  key: string | null,
): [AsyncState<T>, () => void] {
  const [nonce, setNonce] = useState(0)
  const [settled, setSettled] = useState<{ id: string; result: Settled<T> } | null>(null)
  const run = useEffectEvent(loader)
  const id = key === null ? null : `${key}#${nonce}`

  useEffect(() => {
    if (id === null) return
    const controller = new AbortController()
    run(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setSettled({ id, result: { status: 'success', data } })
      })
      .catch((e: unknown) => {
        if (controller.signal.aborted) return
        setSettled({ id, result: { status: 'error', error: e instanceof Error ? e : new Error('Request failed') } })
      })
    return () => controller.abort()
  }, [id])

  const reload = useCallback(() => setNonce((n) => n + 1), [])
  const state: AsyncState<T> =
    id === null ? { status: 'idle' } : settled && settled.id === id ? settled.result : { status: 'loading' }
  return [state, reload]
}
