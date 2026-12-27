import { useEffect, useRef } from "react"

/**
 * Runs `callback` on a fixed interval until the component unmounts or the
 * interval becomes `null`. The latest callback is always used, so callers do
 * not need to memoize it. Ticks are skipped while the document is hidden or
 * while the previous async tick is still in flight.
 */
export function usePolling(
  callback: () => void | Promise<void>,
  intervalMs: number | null
): void {
  const callbackRef = useRef(callback)

  useEffect(() => {
    callbackRef.current = callback
  }, [callback])

  useEffect(() => {
    if (intervalMs === null) {
      return
    }
    let inFlight = false
    const tick = () => {
      if (inFlight || document.visibilityState === "hidden") {
        return
      }
      inFlight = true
      void Promise.resolve()
        .then(() => callbackRef.current())
        .catch(() => undefined)
        .finally(() => {
          inFlight = false
        })
    }
    const timer = window.setInterval(tick, intervalMs)
    return () => window.clearInterval(timer)
  }, [intervalMs])
}
