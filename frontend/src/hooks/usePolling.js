import { useCallback, useEffect, useRef, useState } from 'react'

export function usePolling(fetchFn, stopCondition, intervalMs = 2000) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [isPolling, setIsPolling] = useState(false)
  const timerRef = useRef(null)

  const stop = useCallback(() => {
    if (timerRef.current) {
      clearInterval(timerRef.current)
      timerRef.current = null
    }
    setIsPolling(false)
  }, [])

  // Accept an optional id so callers can pass fresh values
  // without depending on React state having been applied yet
  const start = useCallback((id) => {
    setIsPolling(true)
    const tick = async () => {
      try {
        const result = await fetchFn(id)
        setData(result)
        if (stopCondition(result)) stop()
      } catch (e) {
        setError(e)
        stop()
      }
    }
    tick()
    timerRef.current = setInterval(tick, intervalMs)
  }, [fetchFn, stopCondition, intervalMs, stop])

  useEffect(() => () => stop(), [stop])

  return { data, error, isPolling, start, stop }
}
