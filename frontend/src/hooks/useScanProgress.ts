import { useEffect, useEffectEvent, useState } from 'react'
import { getScan, type ScanRun } from '../lib/scans'

export const POLL_INTERVAL_MS = 1500

interface Progress {
  id: string
  scan: ScanRun | null
  error: Error | null
}

/**
 * Follows one scan until it is no longer running. The backend runs scans as background jobs: this polls the scan
 * status (counts only) and calls `onSettled` once, when the scan completed or failed.
 */
export function useScanProgress(scanId: string | null, onSettled: (scan: ScanRun) => void): Progress | null {
  const [progress, setProgress] = useState<Progress | null>(null)
  const settled = useEffectEvent(onSettled)

  useEffect(() => {
    if (scanId === null) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined

    const tick = async () => {
      try {
        const scan = await getScan(scanId, controller.signal)
        if (controller.signal.aborted) return
        setProgress({ id: scanId, scan, error: null })
        if (scan.status === 'running') timer = setTimeout(() => void tick(), POLL_INTERVAL_MS)
        else settled(scan)
      } catch (e) {
        if (controller.signal.aborted) return
        setProgress({ id: scanId, scan: null, error: e instanceof Error ? e : new Error('Could not read the scan status.') })
      }
    }
    void tick()

    return () => {
      controller.abort()
      if (timer !== undefined) clearTimeout(timer)
    }
  }, [scanId])

  return progress !== null && progress.id === scanId ? progress : null
}
