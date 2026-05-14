import { useCallback, useState } from 'react'
import { submitFile as apiSubmit, getJobStatus, getReportUrl } from '../api/triageClient'
import { usePolling } from './usePolling'

const DONE = new Set(['COMPLETE', 'FAILED'])

export function useTriageJob() {
  const [phase, setPhase] = useState('idle')
  const [jobId, setJobId] = useState(null)
  const [uploadError, setUploadError] = useState(null)

  // fetchFn and stopCondition are stable — jobId passed in at start time
  const fetchStatus = useCallback(
    (id) => getJobStatus(id),
    []
  )
  const stopCondition = useCallback((job) => DONE.has(job?.status), [])

  const { data: job, error: pollError, start: startPolling } = usePolling(
    fetchStatus, stopCondition, 2000
  )

  const submitFile = useCallback(async (file) => {
    setPhase('uploading')
    setUploadError(null)
    try {
      const { job_id } = await apiSubmit(file)
      setJobId(job_id)
      setPhase('polling')
      // Pass job_id directly — don't rely on state being set yet
      startPolling(job_id)
    } catch (e) {
      setUploadError(e)
      setPhase('error')
    }
  }, [startPolling])

  const reset = useCallback(() => {
    setPhase('idle')
    setJobId(null)
    setUploadError(null)
  }, [])

  const currentPhase = job?.status === 'COMPLETE' ? 'complete'
    : job?.status === 'FAILED' ? 'error'
    : phase

  return {
    phase: currentPhase,
    job,
    jobId,
    error: uploadError || pollError,
    submitFile,
    reset,
    reportUrl: jobId ? getReportUrl(jobId) : null,
  }
}
