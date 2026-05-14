const BASE = '/api/triage'

export async function submitFile(file) {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${BASE}/`, { method: 'POST', body: form })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function getJobStatus(jobId) {
  const res = await fetch(`${BASE}/${jobId}`)
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export function getReportUrl(jobId) {
  return `${BASE}/${jobId}/report`
}
