import React, { useState } from 'react';
import { apiPost } from './contracts';

interface ReportExportModalProps {
  isOpen: boolean;
  onClose: () => void;
  investigationId: string;
  token: string;
  packageName?: string;
  riskScore?: number;
}

export const ReportExportModal: React.FC<ReportExportModalProps> = ({
  isOpen,
  onClose,
  investigationId,
  token,
  packageName = 'Specimen',
  riskScore = 0,
}) => {
  const [reportType, setReportType] = useState<'executive' | 'technical'>('executive');
  const [format, setFormat] = useState<'pdf' | 'json' | 'html' | 'markdown'>('pdf');
  const [redactSensitive, setRedactSensitive] = useState<boolean>(false);
  const [generating, setGenerating] = useState<boolean>(false);
  const [generatedReport, setGeneratedReport] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleGenerateReport = async () => {
    try {
      setGenerating(true);
      setError(null);
      const res = await apiPost<any, any>(
        `/api/v1/investigations/${investigationId}/reports`,
        token,
        {
          report_type: reportType,
          format: format,
          preferred_model: 'deterministic_reasoner/1.0',
        }
      );
      setGeneratedReport(res);
    } catch (err: any) {
      setError(`Failed to generate report: ${err.message}`);
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = () => {
    if (!generatedReport) return;
    const downloadUrl = `/api/v1/reports/${generatedReport.id}/download?format=${format}`;
    const link = document.createElement('a');
    link.href = downloadUrl;
    link.setAttribute('download', `GARUD-AI-Report-${packageName}-${generatedReport.id.slice(0, 8)}.${format === 'markdown' ? 'md' : format}`);
    // Attach authorization bearer header via fetch blob if needed, or window.open
    fetch(downloadUrl, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((res) => res.blob())
      .then((blob) => {
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `GARUD-AI-Report-${packageName}-${generatedReport.id.slice(0, 8)}.${format === 'markdown' ? 'md' : format}`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        a.remove();
      })
      .catch((err) => {
        setError(`Download failed: ${err.message}`);
      });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Forensic Report Export Modal"
      style={{
        position: 'fixed',
        inset: 0,
        backgroundColor: 'rgba(5, 8, 17, 0.8)',
        backdropFilter: 'blur(8px)',
        zIndex: 9999,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '20px',
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        style={{
          width: '100%',
          maxWidth: '680px',
          backgroundColor: '#0a0f1d',
          border: '1px solid #1e293b',
          borderRadius: '12px',
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.7), 0 0 25px rgba(0, 240, 255, 0.2)',
          display: 'flex',
          flexDirection: 'column',
          maxHeight: '90vh',
          overflow: 'hidden',
          color: '#f8fafc',
        }}
      >
        {/* Header */}
        <div
          style={{
            padding: '20px 24px',
            borderBottom: '1px solid #1e293b',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            backgroundColor: '#070a14',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span style={{ fontSize: '1.4rem' }}>📑</span>
            <div>
              <h3 style={{ margin: 0, fontSize: '1.2rem', fontWeight: 700 }}>
                Forensic Report Export & Verification
              </h3>
              <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>
                {packageName} — Investigation {investigationId.slice(0, 8)}
              </span>
            </div>
          </div>

          <button
            onClick={onClose}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#94a3b8',
              fontSize: '1.2rem',
              cursor: 'pointer',
            }}
          >
            ✕
          </button>
        </div>

        {/* Content Body */}
        <div style={{ padding: '24px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Format & Type Selection */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: '#00f0ff', marginBottom: '8px' }}>
                REPORT DOSSIER TYPE
              </label>
              <div style={{ display: 'flex', gap: '8px' }}>
                {(['executive', 'technical'] as const).map((t) => (
                  <button
                    key={t}
                    onClick={() => setReportType(t)}
                    style={{
                      flex: 1,
                      padding: '10px',
                      borderRadius: '6px',
                      backgroundColor: reportType === t ? 'rgba(0, 240, 255, 0.15)' : '#111827',
                      border: reportType === t ? '1px solid #00f0ff' : '1px solid #334155',
                      color: reportType === t ? '#00f0ff' : '#94a3b8',
                      fontWeight: 600,
                      fontSize: '0.85rem',
                      cursor: 'pointer',
                      textTransform: 'capitalize',
                    }}
                  >
                    {t}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label style={{ display: 'block', fontSize: '0.8rem', fontWeight: 600, color: '#00f0ff', marginBottom: '8px' }}>
                EXPORT FORMAT
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '6px' }}>
                {(['pdf', 'json', 'html', 'markdown'] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => setFormat(f)}
                    style={{
                      padding: '10px 4px',
                      borderRadius: '6px',
                      backgroundColor: format === f ? 'rgba(0, 240, 255, 0.15)' : '#111827',
                      border: format === f ? '1px solid #00f0ff' : '1px solid #334155',
                      color: format === f ? '#00f0ff' : '#94a3b8',
                      fontWeight: 700,
                      fontSize: '0.8rem',
                      cursor: 'pointer',
                      textTransform: 'uppercase',
                    }}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Redaction Policy Toggle */}
          <div
            style={{
              padding: '12px 16px',
              backgroundColor: '#111827',
              borderRadius: '8px',
              border: '1px solid #1e293b',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <div>
              <div style={{ fontWeight: 600, fontSize: '0.85rem' }}>Law Enforcement Redaction Policy</div>
              <div style={{ color: '#64748b', fontSize: '0.75rem' }}>
                Hash raw internal indicators and sanitize sensitive C2 infrastructure for multi-agency sharing.
              </div>
            </div>
            <input
              type="checkbox"
              checked={redactSensitive}
              onChange={(e) => setRedactSensitive(e.target.checked)}
              style={{ width: '18px', height: '18px', accentColor: '#00f0ff', cursor: 'pointer' }}
            />
          </div>

          {/* Generated Report Summary Preview */}
          {generatedReport && (
            <div
              style={{
                padding: '16px',
                backgroundColor: 'rgba(0, 230, 118, 0.05)',
                border: '1px solid rgba(0, 230, 118, 0.3)',
                borderRadius: '8px',
                display: 'flex',
                flexDirection: 'column',
                gap: '8px',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ color: '#00e676', fontWeight: 700, fontSize: '0.9rem' }}>
                  ✓ Immutable Forensic Report Generated
                </span>
                <span style={{ fontSize: '0.75rem', fontFamily: 'monospace', color: '#94a3b8' }}>
                  ID: {generatedReport.id.slice(0, 8)}...
                </span>
              </div>
              <p style={{ margin: 0, fontSize: '0.85rem', color: '#e2e8f0' }}>
                {generatedReport.executive_summary || generatedReport.summary}
              </p>
              <div style={{ fontSize: '0.75rem', color: '#64748b' }}>
                Risk Score: <b>{generatedReport.risk_score}/100</b> ({generatedReport.risk_severity.toUpperCase()}) • ATT&CK Techniques: <b>{generatedReport.attack_matrix?.techniques?.length || 0}</b> • IOCs: <b>{generatedReport.ioc_summary?.items?.length || 0}</b>
              </div>
            </div>
          )}

          {error && (
            <div style={{ padding: '10px 14px', backgroundColor: 'rgba(255, 23, 68, 0.15)', border: '1px solid #ff1744', borderRadius: '6px', color: '#fca5a5', fontSize: '0.85rem' }}>
              ⚠️ {error}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div
          style={{
            padding: '16px 24px',
            borderTop: '1px solid #1e293b',
            display: 'flex',
            justifyContent: 'flex-end',
            gap: '12px',
            backgroundColor: '#070a14',
          }}
        >
          <button
            onClick={onClose}
            style={{
              padding: '8px 16px',
              backgroundColor: 'transparent',
              border: '1px solid #334155',
              borderRadius: '6px',
              color: '#94a3b8',
              cursor: 'pointer',
              fontWeight: 600,
            }}
          >
            Close
          </button>

          {!generatedReport ? (
            <button
              onClick={handleGenerateReport}
              disabled={generating}
              style={{
                padding: '8px 20px',
                backgroundColor: generating ? '#334155' : '#00f0ff',
                color: generating ? '#94a3b8' : '#050811',
                border: 'none',
                borderRadius: '6px',
                fontWeight: 700,
                cursor: generating ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
              }}
            >
              {generating ? 'Compiling Snapshot...' : `Generate ${format.toUpperCase()} Report`}
            </button>
          ) : (
            <button
              onClick={handleDownload}
              style={{
                padding: '8px 20px',
                backgroundColor: '#00e676',
                color: '#050811',
                border: 'none',
                borderRadius: '6px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                boxShadow: '0 0 15px rgba(0, 230, 118, 0.4)',
              }}
            >
              📥 Download {format.toUpperCase()}
            </button>
          )}
        </div>
      </div>
    </div>
  );
};

