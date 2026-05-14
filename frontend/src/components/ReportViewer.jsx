const SEV_CLASS = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low' }

function SeverityBadge({ severity }) {
  const cls = SEV_CLASS[severity?.toLowerCase()] ?? 'badge-unknown'
  return <span className={`badge ${cls}`}>{severity ?? 'unknown'}</span>
}

function MetaRow({ label, value, mono }) {
  return (
    <div style={{ display: 'flex', gap: 12, marginBottom: 6, fontSize: 13 }}>
      <span style={{ color: 'var(--text-2)', minWidth: 90, flexShrink: 0 }}>{label}</span>
      <span style={{
        color: 'var(--text-1)',
        fontFamily: mono ? 'monospace' : undefined,
        wordBreak: 'break-all',
        fontSize: mono ? 11 : 13,
      }}>
        {value ?? '—'}
      </span>
    </div>
  )
}

function Panel({ title, children }) {
  return (
    <div className="panel" style={{ marginBottom: 12 }}>
      <div className="panel-title">{title}</div>
      {children}
    </div>
  )
}

function PlaceholderNotice({ label }) {
  return (
    <div className="placeholder-notice">
      <span>⏳</span>
      <span>{label} — detailed view coming soon</span>
    </div>
  )
}

export function ReportViewer({ job, reportUrl, onReset }) {
  const m = job.metadata

  return (
    <div style={{ maxWidth: 980, margin: '0 auto', padding: '4px 0' }}>

      {/* Top bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <h2 style={{ color: 'var(--text-0)', fontSize: 18, fontWeight: 700 }}>Triage Complete</h2>
          {m.threat_severity && <SeverityBadge severity={m.threat_severity} />}
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <a href={reportUrl} download style={{
            padding: '8px 20px', background: '#cc2200', color: '#fff',
            borderRadius: 6, textDecoration: 'none', fontSize: 13, fontWeight: 600,
          }}>
            Download PDF
          </a>
          <button onClick={onReset} style={{
            padding: '8px 16px', background: 'var(--bg-3)', color: 'var(--text-1)',
            border: '1px solid var(--border-hi)', borderRadius: 6, cursor: 'pointer', fontSize: 13,
          }}>
            New Analysis
          </button>
        </div>
      </div>

      {/* 2-column grid */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>

        {/* File Summary */}
        <Panel title="File Summary">
          <MetaRow label="Name"    value={m.file_name} />
          <MetaRow label="Type"    value={m.file_type} />
          <MetaRow label="Size"    value={m.file_size ? `${(m.file_size / 1024).toFixed(1)} KB` : '—'} />
          <MetaRow label="Entropy" value={m.entropy != null ? m.entropy.toFixed(4) : '—'} />
          <MetaRow label="MD5"     value={m.md5}    mono />
          <MetaRow label="SHA256"  value={m.sha256} mono />
        </Panel>

        {/* Threat Classification */}
        <Panel title="Threat Classification">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 14 }}>
            <SeverityBadge severity={m.threat_severity} />
            {m.threat_category && m.threat_category !== 'unknown' && (
              <span className="badge badge-unknown">{m.threat_category}</span>
            )}
            {m.threat_family && m.threat_family !== 'unknown' && (
              <span style={{ fontSize: 13, color: 'var(--text-1)', alignSelf: 'center' }}>
                {m.threat_family}
              </span>
            )}
          </div>
          {m.classification_confidence != null && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-2)' }}>
                <span>Confidence</span>
                <span>{Math.round(m.classification_confidence * 100)}%</span>
              </div>
              <div className="confidence-bar">
                <div className="confidence-fill" style={{ width: `${Math.round(m.classification_confidence * 100)}%` }} />
              </div>
            </div>
          )}
          {!m.threat_severity && <PlaceholderNotice label="Classification" />}
        </Panel>

        {/* ATT&CK */}
        <Panel title={`MITRE ATT&CK — ${m.technique_count ?? 0} technique${m.technique_count !== 1 ? 's' : ''}`}>
          <div style={{ marginBottom: m.yara_match_count > 0 ? 10 : 0 }}>
            {(m.tactics || []).map(t => (
              <span key={t} style={{
                display: 'inline-block', padding: '3px 10px', margin: '3px 4px 3px 0',
                background: '#2a0800', borderRadius: 12, fontSize: 12, color: '#ff8080',
              }}>{t}</span>
            ))}
            {!m.tactics?.length && (
              <span style={{ color: 'var(--text-3)', fontSize: 13 }}>No techniques mapped</span>
            )}
          </div>
          {m.yara_match_count > 0 && (
            <div style={{ fontSize: 12, color: 'var(--text-2)', borderTop: '1px solid var(--border)', paddingTop: 8 }}>
              {m.yara_match_count} YARA rule{m.yara_match_count !== 1 ? 's' : ''} matched
            </div>
          )}
        </Panel>

        {/* IOC Summary */}
        <Panel title="IOC Summary">
          {m.ioc_count > 0 ? (
            <>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                padding: '7px 0', borderBottom: '1px solid var(--border)', marginBottom: 10 }}>
                <span style={{ fontSize: 13, color: 'var(--text-1)' }}>Total IOCs extracted</span>
                <span style={{ fontSize: 13, fontWeight: 600, color: '#4488cc', fontFamily: 'monospace' }}>
                  {m.ioc_count}
                </span>
              </div>
              <PlaceholderNotice label="IOC detail view (IPs, domains, registry keys)" />
            </>
          ) : (
            <PlaceholderNotice label="IOC extraction" />
          )}
        </Panel>

        {/* Sandbox Predictions */}
        <Panel title="Predicted Behaviors">
          {m.predicted_behaviors?.length > 0 ? (
            <>
              {m.predicted_behaviors.slice(0, 5).map((b, i) => (
                <div key={i} style={{
                  display: 'flex', gap: 10, padding: '6px 0',
                  borderBottom: '1px solid var(--border)', fontSize: 13, color: 'var(--text-1)',
                }}>
                  <span style={{ color: 'var(--text-3)', flexShrink: 0 }}>▸</span>
                  {b}
                </div>
              ))}
              {m.sandbox_confidence != null && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-2)' }}>
                    <span>Prediction confidence</span>
                    <span>{Math.round(m.sandbox_confidence * 100)}%</span>
                  </div>
                  <div className="confidence-bar">
                    <div className="confidence-fill" style={{ width: `${Math.round(m.sandbox_confidence * 100)}%` }} />
                  </div>
                </div>
              )}
              <div style={{ marginTop: 10 }}>
                <PlaceholderNotice label="Live sandbox detonation" />
              </div>
            </>
          ) : (
            <PlaceholderNotice label="Sandbox analysis" />
          )}
        </Panel>

        {/* String Analysis */}
        <Panel title="String Analysis">
          {m.suspicious_string_count > 0 ? (
            <>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                padding: '7px 0', borderBottom: '1px solid var(--border)', marginBottom: 10 }}>
                <span style={{ fontSize: 13, color: 'var(--text-1)' }}>Suspicious strings</span>
                <span style={{ fontSize: 13, fontWeight: 600, color: '#ff9944', fontFamily: 'monospace' }}>
                  {m.suspicious_string_count}
                </span>
              </div>
              <PlaceholderNotice label="String detail view with annotations" />
            </>
          ) : (
            <PlaceholderNotice label="String enrichment" />
          )}
        </Panel>

      </div>

      <p style={{ color: 'var(--text-3)', fontSize: 12, textAlign: 'center', marginTop: 20 }}>
        Full findings in the PDF report
      </p>
    </div>
  )
}
