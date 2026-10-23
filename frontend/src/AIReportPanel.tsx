import React, { useState } from 'react';
import type { AIInsightsView, InvestigationReportView } from './contracts';

interface AIReportPanelProps {
  insights: AIInsightsView | null;
  reports: InvestigationReportView[];
  riskScore: number;
  riskSeverity: string;
  busy: boolean;
  token: string;
  investigationId: string;
  onGenerateReport: (reportType: 'executive' | 'technical', format: 'html' | 'markdown' | 'json' | 'pdf') => void;
  openEvidence: (id: string) => void;
  onSelectFinding?: (findingId: string) => void;
}

export default function AIReportPanel({
  insights,
  reports,
  riskScore,
  riskSeverity,
  busy,
  token,
  investigationId,
  onGenerateReport,
  openEvidence,
  onSelectFinding,
}: AIReportPanelProps) {
  const [reportType, setReportType] = useState<'executive' | 'technical'>('executive');
  const [reportFormat, setReportFormat] = useState<'html' | 'markdown' | 'json' | 'pdf'>('pdf');
  const [selectedReport, setSelectedReport] = useState<InvestigationReportView | null>(null);

  const sevUpper = (riskSeverity || 'info').toUpperCase();
  const scoreColor =
    sevUpper === 'CRITICAL'
      ? '#f43f5e'
      : sevUpper === 'HIGH'
      ? '#fb923c'
      : sevUpper === 'MEDIUM'
      ? '#facc15'
      : sevUpper === 'LOW'
      ? '#4ade80'
      : '#22d3ee';

  const downloadReport = async (reportId: string, format: string) => {
    try {
      const url = `/api/v1/investigations/${investigationId}/reports/${reportId}/download?format=${format}`;
      const res = await fetch(url, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error(`Download failed with status ${res.status}`);
      const blob = await res.blob();
      const objUrl = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      const ext = format === 'markdown' ? 'md' : format;
      a.download = `GARUD-AI-Report-${reportId.slice(0, 8)}.${ext}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(objUrl);
      a.remove();
    } catch (err: any) {
      alert(`Download failed: ${err.message}`);
    }
  };

  return (
    <div className="ai-report-panel">
      {/* Top Banner: Deterministic Risk Score */}
      <div className="risk-banner" role="status">
        <div className="risk-score-gauge">
          <div className="score-circle" style={{ borderColor: scoreColor }}>
            <span className="score-num" style={{ color: scoreColor }}>{riskScore}</span>
            <span className="score-max">/ 100</span>
          </div>
          <div className="score-meta">
            <span className={`risk-badge ${riskSeverity.toLowerCase()}`}>{sevUpper} RISK</span>
            <h3>Deterministic Malware Risk Score</h3>
            <p>
              Calculated deterministically from verified static decompiled findings, dangerous permissions, and curated threat feeds.
            </p>
          </div>
        </div>

        <div className="report-action-box">
          <div className="select-row">
            <label>
              Scope:
              <select
                value={reportType}
                onChange={e => setReportType(e.target.value as 'executive' | 'technical')}
              >
                <option value="executive">Executive Summary</option>
                <option value="technical">Technical Deep-Dive</option>
              </select>
            </label>
            <label>
              Format:
              <select
                value={reportFormat}
                onChange={e => setReportFormat(e.target.value as 'html' | 'markdown' | 'json' | 'pdf')}
              >
                <option value="pdf">PDF Forensic Dossier</option>
                <option value="html">HTML Report</option>
                <option value="markdown">Markdown</option>
                <option value="json">JSON</option>
              </select>
            </label>
          </div>
          <button
            type="button"
            className="phase-action"
            disabled={busy}
            onClick={() => onGenerateReport(reportType, reportFormat)}
          >
            {busy ? 'Generating…' : 'Generate Forensic Report'}
          </button>
        </div>
      </div>

      {/* AI Insights Card */}
      <div className="insights-card">
        <div className="insights-header">
          <div>
            <div className="eyebrow">GARUD-AI REASONING ENGINE</div>
            <h3>Evidence-Grounded Threat Analysis</h3>
          </div>
          <div className="model-tag">
            <span className="engine-status-dot" />
            <span>{insights?.model_used || 'deterministic_reasoner/1.0'}</span>
            <span className="engine-kind-pill">
              {insights?.is_llm_generated ? 'Local LLM (Ollama)' : 'Deterministic Safe Fallback'}
            </span>
          </div>
        </div>

        {insights ? (
          <div className="insights-content">
            <div className="summary-block">
              <h4>Executive Summary</h4>
              <p>{insights.executive_summary}</p>
            </div>

            <div className="summary-block">
              <h4>Technical Capabilities & Assessment</h4>
              <p>{insights.technical_summary}</p>
            </div>

            {insights.hypotheses && insights.hypotheses.length > 0 && (
              <div className="hypotheses-block">
                <h4>Adversary Hypotheses & Capabilities ({insights.hypotheses.length})</h4>
                <div className="hypotheses-list">
                  {insights.hypotheses.map((h, idx) => (
                    <div key={idx} className="hypothesis-item">
                      <div className="hypo-top">
                        <strong>{h.hypothesis}</strong>
                        <span className="confidence-pill">{Math.round(h.confidence * 100)}% Confidence</span>
                      </div>
                      {h.threat_family && (
                        <div className="threat-family-tag">
                          Threat Family: <strong>{h.threat_family}</strong>
                        </div>
                      )}
                      {h.supporting_finding_ids && h.supporting_finding_ids.length > 0 && (
                        <div className="citations-row">
                          <span>Evidence Citations:</span>
                          {h.supporting_finding_ids.map(fid => (
                            <button
                              key={fid}
                              type="button"
                              className="chip-link"
                              onClick={() => onSelectFinding && onSelectFinding(fid)}
                            >
                              Finding {fid.slice(0, 10)}…
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {insights.mitigation_recommendations && insights.mitigation_recommendations.length > 0 && (
              <div className="mitigations-block">
                <h4>Forensic Recommendations & Containment</h4>
                <ul className="mitigation-list">
                  {insights.mitigation_recommendations.map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <div className="empty-card">
            No AI insights generated yet. Click "Generate Forensic Report" or queue analysis.
          </div>
        )}
      </div>

      {/* Investigation Limitations Warning Card */}
      <div className="limitations-banner">
        <h4>Runtime Telemetry & Enclave Scope</h4>
        <ul>
          <li>All security hypotheses cite verified static finding IDs. The engine does not fabricate findings.</li>
          <li>Dynamic Android runner is offline on Windows host (RUNNER_ENABLED=false).</li>
          <li>Runtime network contacts are documented as unobserved rather than falsely certified as benign.</li>
        </ul>
      </div>

      {/* Saved Reports Section */}
      <div className="reports-section">
        <div className="reports-section-header">
          <h3>Generated Investigation Reports ({reports.length})</h3>
        </div>

        {reports.length === 0 ? (
          <div className="empty-card">
            No reports generated yet for this investigation. Use the form above to generate your first report.
          </div>
        ) : (
          <div className="reports-grid">
            {reports.map(rep => (
              <div key={rep.id} className="report-card">
                <div className="report-card-header">
                  <div>
                    <span className={`format-badge ${rep.format}`}>{rep.format.toUpperCase()}</span>
                    <span className="report-type-badge">{rep.report_type.toUpperCase()}</span>
                  </div>
                  <div className="report-score" style={{ color: rep.risk_score >= 60 ? '#f43f5e' : '#4ade80' }}>
                    Score: {rep.risk_score}/100
                  </div>
                </div>

                <h4 className="report-title">{rep.title}</h4>
                <p className="report-snippet">{rep.executive_summary || rep.summary}</p>

                <div className="report-card-footer">
                  <span className="report-time">{new Date(rep.created_at).toLocaleString()}</span>
                  <div className="report-download-group">
                    <button
                      type="button"
                      className="download-btn pdf"
                      onClick={() => downloadReport(rep.id, 'pdf')}
                      title="Download PDF Dossier"
                    >
                      PDF
                    </button>
                    <button
                      type="button"
                      className="download-btn html"
                      onClick={() => downloadReport(rep.id, 'html')}
                      title="Download HTML Report"
                    >
                      HTML
                    </button>
                    <button
                      type="button"
                      className="download-btn md"
                      onClick={() => downloadReport(rep.id, 'markdown')}
                    >
                      MD
                    </button>
                    <button
                      type="button"
                      className="download-btn json"
                      onClick={() => downloadReport(rep.id, 'json')}
                    >
                      JSON
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

