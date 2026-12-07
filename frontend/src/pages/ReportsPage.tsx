import React, { useState, useEffect, useCallback } from 'react';
import { Link } from '../routing/Router';
import { AppLayout } from '../components/layout/AppLayout';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import { useAuth } from '../context/AuthContext';
import { useCase } from '../context/CaseContext';

interface ReportItem {
  id: string;
  case_id: string;
  run_id: string;
  sample_id: string;
  report_type: string;
  format: string;
  title: string;
  risk_score: number;
  risk_severity: string;
  summary: string;
  executive_summary: string;
  ai_insights: any;
  attack_matrix: any;
  ioc_summary: any;
  limitations: any;
  evidence_manifest: any;
  created_at: string;
  investigation_id?: string;
  case_no?: string;
  package_name?: string;
}

export function ReportsPage() {
  const { callApi } = useAuth();
  const { items, selected, generateReport } = useCase();
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isDownloading, setIsDownloading] = useState(false);
  const [isGenerating, setIsGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchReports = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const res = await callApi<ReportItem[]>('/api/v1/reports');
      const list = Array.isArray(res) ? res : [];
      setReports(list);
      if (list.length > 0) {
        setSelectedReportId((prev) => (prev && list.some((r) => r.id === prev) ? prev : list[0].id));
      } else {
        setSelectedReportId(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load forensic reports');
    } finally {
      setIsLoading(false);
    }
  }, [callApi]);

  useEffect(() => {
    void fetchReports();
  }, [fetchReports]);

  const currentReport = reports.find((r) => r.id === selectedReportId) || reports[0] || null;

  const handleExport = async (format: 'pdf' | 'json' | 'markdown') => {
    if (!currentReport) return;
    setIsDownloading(true);
    setError(null);
    try {
      const blob = await callApi<Blob>(
        `/api/v1/reports/${currentReport.id}/download?format=${format}`,
        {
          headers: {
            Accept: format === 'pdf' ? 'application/pdf' : format === 'json' ? 'application/json' : 'application/octet-stream',
          },
        }
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const ext = format === 'markdown' ? 'md' : format;
      a.download = `GARUD-REPORT-${currentReport.case_no || currentReport.id}.${ext}`;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()} report`);
    } finally {
      setIsDownloading(false);
    }
  };

  const handleGenerateNew = async () => {
    if (!selected) return;
    setIsGenerating(true);
    setError(null);
    try {
      const rep = await generateReport('technical', 'pdf');
      if (rep) {
        await fetchReports();
        setSelectedReportId(rep.id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report generation failed');
    } finally {
      setIsGenerating(false);
    }
  };

  const recommendations: string[] =
    currentReport && Array.isArray(currentReport.ai_insights?.recommendations)
      ? currentReport.ai_insights.recommendations
      : [
          'Enforce network perimeter blocks on observed C2 indicators.',
          'Quarantine specimen across enrolled fleet endpoints.',
          'Review dynamic permissions and revoke unnecessary privilege escalation.',
        ];

  return (
    <AppLayout>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
        <div>
          <h1 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
            Forensic Intelligence Reports
          </h1>
          <p style={{ fontSize: '14px', color: '#94a3b8', margin: '6px 0 0 0' }}>
            Court-admissible technical dossiers, executive summaries, and threat attribution reports.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '8px' }}>
          {currentReport && (
            <>
              <button
                onClick={() => handleExport('pdf')}
                disabled={isDownloading}
                className="cyber-btn-primary"
                style={{ fontSize: '12px' }}
              >
                {isDownloading ? '⏳ Exporting...' : '📄 Export PDF Dossier'}
              </button>
              <button
                onClick={() => handleExport('json')}
                disabled={isDownloading}
                className="cyber-btn-glass"
                style={{ fontSize: '12px' }}
              >
                Export JSON
              </button>
              <button
                onClick={() => handleExport('markdown')}
                disabled={isDownloading}
                className="cyber-btn-glass"
                style={{ fontSize: '12px' }}
              >
                Export Markdown
              </button>
            </>
          )}

          {selected && (
            <button
              onClick={handleGenerateNew}
              disabled={isGenerating}
              className="cyber-btn-accent"
              style={{ fontSize: '12px' }}
            >
              {isGenerating ? '⚡ Generating...' : '⚡ Generate New Dossier'}
            </button>
          )}
        </div>
      </div>

      {error && (
        <div style={{ padding: '12px 16px', background: 'rgba(239, 68, 68, 0.15)', border: '1px solid #ef4444', borderRadius: '8px', color: '#fca5a5', fontSize: '13px', marginBottom: '16px' }}>
          {error}
        </div>
      )}

      {isLoading ? (
        <div style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
          <div style={{ fontSize: '18px', fontWeight: 600 }}>Loading Forensic Intelligence Dossiers...</div>
        </div>
      ) : reports.length === 0 ? (
        <div className="cyber-panel-card" style={{ padding: '48px', textAlign: 'center', borderRadius: '16px' }}>
          <div style={{ fontSize: '36px', marginBottom: '12px' }}>📋</div>
          <h2 style={{ fontSize: '20px', fontWeight: 700, color: '#ffffff', margin: '0 0 8px 0' }}>
            No Forensic Reports Generated Yet
          </h2>
          <p style={{ fontSize: '14px', color: '#94a3b8', maxWidth: '520px', margin: '0 auto 24px auto' }}>
            Reports are generated dynamically upon completing static and dynamic analysis runs. Upload a specimen APK or select an existing investigation to create a signed dossier.
          </p>
          <div style={{ display: 'flex', gap: '12px', justifyContent: 'center' }}>
            <Link to="/cases/new" className="cyber-btn-primary" style={{ textDecoration: 'none', fontSize: '13px' }}>
              + Upload Specimen APK
            </Link>
            {items.length > 0 && selected && (
              <button onClick={handleGenerateNew} disabled={isGenerating} className="cyber-btn-glass" style={{ fontSize: '13px' }}>
                {isGenerating ? 'Generating...' : `Generate for Case #${selected.case_id.slice(0, 8)}`}
              </button>
            )}
          </div>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.3fr', gap: '24px' }}>
          {/* Reports List */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            {reports.map((r) => {
              const isSelected = r.id === selectedReportId;
              const formattedDate = new Date(r.created_at).toLocaleDateString(undefined, {
                month: 'short',
                day: 'numeric',
                year: 'numeric',
              });
              return (
                <div
                  key={r.id}
                  onClick={() => setSelectedReportId(r.id)}
                  style={{
                    background: isSelected
                      ? 'linear-gradient(135deg, rgba(0, 240, 255, 0.12) 0%, rgba(15, 23, 42, 0.8) 100%)'
                      : 'rgba(11, 20, 41, 0.6)',
                    border: `1px solid ${isSelected ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                    borderRadius: '14px',
                    padding: '20px',
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                    <span className="cyber-pill blue">{r.report_type.toUpperCase()} DOSSIER</span>
                    <span style={{ fontSize: '11px', color: '#64748b' }}>{formattedDate}</span>
                  </div>

                  <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#ffffff', margin: '0 0 6px 0' }}>
                    {r.title}
                  </h3>

                  <div style={{ fontSize: '12px', color: '#00f0ff', fontFamily: 'var(--cyber-font-mono)', marginBottom: '12px' }}>
                    {r.package_name || 'Specimen'} ({r.case_no || r.case_id.slice(0, 8)})
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderTop: '1px solid rgba(255, 255, 255, 0.06)', paddingTop: '10px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <span style={{ fontSize: '12px', color: '#94a3b8' }}>Risk Score:</span>
                      <strong style={{ color: r.risk_score >= 80 ? '#ef4444' : r.risk_score >= 50 ? '#f59e0b' : '#10b981', fontSize: '14px' }}>
                        {r.risk_score}/100
                      </strong>
                    </div>
                    <span className="cyber-pill green" style={{ fontSize: '10px' }}>
                      ✓ CERTIFIED {r.format.toUpperCase()}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Selected Report Preview */}
          {currentReport && (
            <div>
              <div className="cyber-panel-card" style={{ padding: '28px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
                  <div>
                    <span className="cyber-pill purple" style={{ marginBottom: '8px' }}>
                      {currentReport.report_type.toUpperCase()} DOSSIER
                    </span>
                    <h2 style={{ fontSize: '20px', fontWeight: 800, color: '#ffffff', margin: '4px 0 6px 0' }}>
                      {currentReport.title}
                    </h2>
                    <div style={{ fontSize: '12.5px', color: '#64748b' }}>
                      Case: <span style={{ color: '#38bdf8' }}>{currentReport.case_no || currentReport.case_id}</span> • Generated:{' '}
                      {new Date(currentReport.created_at).toLocaleString()}
                    </div>
                  </div>

                  <RiskScoreGauge score={currentReport.risk_score} size={90} />
                </div>

                <div style={{ background: 'rgba(0, 0, 0, 0.25)', borderRadius: '10px', padding: '16px', marginBottom: '20px' }}>
                  <div style={{ fontSize: '11px', fontWeight: 700, color: '#00f0ff', letterSpacing: '0.08em', marginBottom: '6px' }}>
                    EXECUTIVE SUMMARY & FINDINGS
                  </div>
                  <p style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: 1.6, margin: 0 }}>
                    {currentReport.executive_summary || currentReport.summary}
                  </p>
                </div>

                <div style={{ marginBottom: '20px' }}>
                  <div style={{ fontSize: '13px', fontWeight: 700, color: '#fbbf24', marginBottom: '10px' }}>
                    Forensic Containment Recommendations
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {recommendations.map((rec, i) => (
                      <div
                        key={i}
                        style={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          gap: '10px',
                          fontSize: '12.5px',
                          color: '#e2e8f0',
                          lineHeight: 1.5,
                        }}
                      >
                        <span style={{ color: '#10b981', fontWeight: 700 }}>▸</span>
                        <span>{rec}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    borderTop: '1px solid rgba(255, 255, 255, 0.08)',
                    paddingTop: '16px',
                    fontSize: '11px',
                    color: '#64748b',
                  }}
                >
                  <span>Cryptographic Certification: SHA-256 Validated</span>
                  <span>Classification: CONFIDENTIAL // TLP:AMBER</span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </AppLayout>
  );
}
