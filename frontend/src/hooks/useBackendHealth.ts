import { useEffect, useState } from 'react'
import { getHealth, type HealthResponse } from '../lib/api'

export type HealthState =
  | { state: 'loading' }
  | { state: 'online'; data: HealthResponse }
  | { state: 'offline'; error: string }

export function useBackendHealth(pollMs = 15000): HealthState {
  const [health, setHealth] = useState<HealthState>({ state: 'loading' })

  useEffect(() => {
    let cancelled = false
    let controller = new AbortController()

    const check = async () => {
      controller = new AbortController()
      try {
        const data = await getHealth(controller.signal)
        if (!cancelled) setHealth({ state: 'online', data })
      } catch (e) {
        if (!cancelled && !(e instanceof DOMException && e.name === 'AbortError')) {
          setHealth({ state: 'offline', error: e instanceof Error ? e.message : 'Unreachable' })
        }
      }
    }

    void check()
    const id = window.setInterval(() => void check(), pollMs)
    return () => {
      cancelled = true
      controller.abort()
      window.clearInterval(id)
    }
  }, [pollMs])

  return health
}
