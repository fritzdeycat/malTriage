import { useTriageJob } from './hooks/useTriageJob'
import { DropZone } from './components/DropZone'
import { AnalysisProgress } from './components/AnalysisProgress'
import { ReportViewer } from './components/ReportViewer'

const NAV_TABS = [
  { id: 'analysis', label: 'Analysis',   active: true  },
  { id: 'history',  label: 'History',    active: false, soon: true },
  { id: 'rules',    label: 'YARA Rules', active: false, soon: true },
  { id: 'settings', label: 'Settings',   active: false, soon: true },
]

export default function App() {
  const { phase, job, error, submitFile, reset, reportUrl } = useTriageJob()
  const isComplete = phase === 'complete'

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>

      <header style={{
        height: 48, padding: '0 24px',
        borderBottom: '1px solid var(--border)',
        background: 'var(--bg-1)',
        display: 'flex', alignItems: 'stretch',
      }}>
        {/* Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 9, marginRight: 32 }}>
          <span style={{ fontSize: 16 }}>🔬</span>
          <span style={{ fontSize: 15, fontWeight: 700, color: 'var(--text-0)', letterSpacing: -0.3 }}>
            MalTriage
          </span>
          <span style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 1 }}>v1.0.0</span>
        </div>

        {/* Nav */}
        <nav style={{ display: 'flex', alignItems: 'stretch' }}>
          {NAV_TABS.map(tab => (
            <div key={tab.id} style={{
              display: 'flex', alignItems: 'center', gap: 6,
              padding: '0 16px', fontSize: 13,
              color: tab.active ? 'var(--text-0)' : 'var(--text-3)',
              borderBottom: tab.active ? '2px solid #cc2200' : '2px solid transparent',
              cursor: tab.active ? 'default' : 'not-allowed',
              userSelect: 'none',
            }}>
              {tab.label}
              {tab.soon && (
                <span style={{
                  fontSize: 9, padding: '1px 5px',
                  background: 'var(--bg-3)', color: 'var(--text-3)',
                  borderRadius: 4, fontWeight: 600,
                }}>SOON</span>
              )}
            </div>
          ))}
        </nav>

        {/* Status dot */}
        <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{
            width: 7, height: 7, borderRadius: '50%',
            background: isComplete ? '#44bb66'
              : (phase === 'uploading' || phase === 'polling') ? '#ccaa22'
              : phase === 'error' ? '#ff4422'
              : 'var(--bg-4)',
          }} />
          <span style={{ fontSize: 11, color: 'var(--text-3)' }}>
            {phase === 'idle' ? 'Ready' : phase === 'uploading' ? 'Uploading'
              : phase === 'polling' ? 'Analyzing' : isComplete ? 'Done' : 'Error'}
          </span>
        </div>
      </header>

      <main style={{
        flex: 1,
        display: 'flex',
        alignItems: isComplete ? 'flex-start' : 'center',
        justifyContent: 'center',
        padding: isComplete ? '28px 16px' : '48px 16px',
      }}>
        <div style={{ width: '100%', maxWidth: isComplete ? 980 : 680 }}>

          {phase === 'idle' && (
            <DropZone onFileAccepted={submitFile} disabled={false} />
          )}

          {(phase === 'uploading' || phase === 'polling') && (
            <AnalysisProgress job={job} fileName={job?.file_name ?? '...'} />
          )}

          {isComplete && (
            <ReportViewer job={job} reportUrl={reportUrl} onReset={reset} />
          )}

          {phase === 'error' && (
            <div style={{ textAlign: 'center' }}>
              <AnalysisProgress job={job} fileName={job?.file_name ?? '...'} />
              <button onClick={reset} style={{
                marginTop: 20, padding: '10px 24px',
                background: 'var(--bg-3)', color: 'var(--text-1)',
                border: '1px solid var(--border-hi)', borderRadius: 6,
                cursor: 'pointer', fontSize: 13,
              }}>
                Try Again
              </button>
              {error && !job && (
                <p style={{ color: '#ff6b6b', marginTop: 12, fontSize: 13 }}>{error.message}</p>
              )}
            </div>
          )}
        </div>
      </main>
    </div>
  )
}
