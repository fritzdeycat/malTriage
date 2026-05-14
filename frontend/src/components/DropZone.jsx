import { useCallback } from 'react'
import { useDropzone } from 'react-dropzone'

export function DropZone({ onFileAccepted, disabled }) {
  const onDrop = useCallback(
    (accepted) => { if (accepted.length > 0) onFileAccepted(accepted[0]) },
    [onFileAccepted]
  )
  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop, multiple: false, disabled, maxSize: 50 * 1024 * 1024,
  })
  return (
    <div
      {...getRootProps()}
      style={{
        border: `2px dashed ${isDragActive ? '#cc0000' : '#333'}`,
        borderRadius: 12,
        padding: '64px 40px',
        textAlign: 'center',
        cursor: disabled ? 'not-allowed' : 'pointer',
        background: isDragActive ? '#1a0000' : '#141414',
        transition: 'all 0.15s',
        opacity: disabled ? 0.5 : 1,
      }}
    >
      <input {...getInputProps()} />
      <div style={{ fontSize: 52, marginBottom: 14 }}>🔬</div>
      <p style={{ fontSize: 18, color: '#ccc', marginBottom: 6 }}>
        {isDragActive ? 'Drop to analyze...' : 'Drop a malware sample here'}
      </p>
      <p style={{ fontSize: 13, color: '#555' }}>
        PE / ELF / DLL / SO / BIN &nbsp;·&nbsp; max 50 MB &nbsp;·&nbsp; click to browse
      </p>
    </div>
  )
}
