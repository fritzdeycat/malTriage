import { useEffect, useState } from 'react'

const STATUS_LABELS = {
  PENDING: 'Queued — pipeline starting...',
  RUNNING: 'Analyzing: static extraction → ATT&CK mapping → report generation',
  FAILED: 'Analysis failed',
}

export function AnalysisProgress({ job, fileName }) {
  const status = job?.status || 'PENDING'
  const [elapsed, setElapsed] = useState(0)

  useEffect(() => {
    if (!job?.submitted_at || status === 'FAILED') return
    const start = new Date(job.submitted_at).getTime()
    const id = setInterval(() => setElapsed(Math.round((Date.now() - start) / 1000)), 1000)
    return () => clearInterval(id)
  }, [job?.submitted_at, status])

  return (
    <div style={{ textAlign: 'center', padding: '48px 20px' }}>
      <div style={{ fontSize: 52, marginBottom: 16 }}>{status === 'FAILED' ? '❌' : '⚙️'}</div>
      <h2 style={{ color: '#e0e0e0', marginBottom: 8 }}>
        {status === 'FAILED' ? 'Analysis Failed' : 'Analyzing...'}
      </h2>
      <p style={{ color: '#888', marginBottom: 4, fontSize: 14 }}>{fileName}</p>
      <p style={{ color: '#555', fontSize: 13, marginBottom: status !== 'FAILED' ? 10 : 0 }}>
        {STATUS_LABELS[status] || status}
      </p>
      {status !== 'FAILED' && (
        <p style={{ color: '#444', fontSize: 12 }}>Elapsed: {elapsed}s</p>
      )}
      {job?.error && (
        <div style={{ marginTop: 16, padding: '12px 16px', background: '#1a0000',
          borderRadius: 8, color: '#ff6b6b', fontSize: 13, maxWidth: 500, margin: '16px auto 0' }}>
          {job.error}
        </div>
      )}
    </div>
  )
}
