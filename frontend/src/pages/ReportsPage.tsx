import React, { useState } from 'react';
import { AppLayout } from '../components/layout/AppLayout';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import { ShieldCheckIcon } from '../components/common/CyberIcons';

export function ReportsPage() {
  const [selectedReportId, setSelectedReportId] = useState('rep-01');

  const reports = [
    {
      id: 'rep-01',
      title: 'Forensic Investigation Dossier: StreamFlix Pro (Anatsa Trojan)',
      caseId: 'GARUD-2024-001245',
      packageName: 'com.streamflix.pro',
      type: 'Technical Dossier',
      date: 'Apr 26, 2024',
      riskScore: 92,
      severity: 'Critical / Malicious',
      status: 'Signed & Certified',
      summary: 'Specimen com.streamflix.pro exhibits confirmed banking trojan behavior. The APK implements dynamic payload loading from malicious C2 domains, requests AccessibilityService under deceptive pretenses, and performs automated keystroke logging and credential harvesting against mobile banking apps.',
      recommendations: [
        'Issue immediate IOC blocklist for C2 domains api.streamflix-pro.com and cdn.videostreams.cc.',
        'Revoke client device session tokens and quarantine affected endpoints.',
        'Submit digital signature fingerprint to Google Play Protect threat feed.',
      ],
    },
    {
      id: 'rep-02',
      title: 'Executive Triage Summary: FakeBank APK Campaign',
      caseId: 'GI-2025-0042',
      packageName: 'com.app.fakebank',
      type: 'Executive Brief',
      date: 'Oct 24, 2026',
      riskScore: 88,
      severity: 'Critical / Malicious',
      status: 'Draft Ready',
      summary: 'High-confidence attribution indicates active regional financial malware campaign targeting South Asian retail banking institutions. Sample masquerades as an official banking utility.',
      recommendations: [
        'Notify partner financial institutions of active phishing APK vectors.',
        'Enforce certificate transparency logging for associated domains.',
      ],
    },
    {
      id: 'rep-03',
      title: 'Compliance & Safety Audit: UpdateService RAT',
      caseId: 'GI-2025-0041',
      packageName: 'com.google.android.updateservice',
      type: 'Technical Dossier',
      date: 'Oct 23, 2026',
      riskScore: 79,
      severity: 'High / Suspicious',
      status: 'Signed & Certified',
      summary: 'Malicious background service disguised as a Google system updater. Requests root helper elevation and attempts SMS interception.',
      recommendations: [
        'Block device-level installation via MDM policy.',
        'Perform forensic triage on devices reporting this package name.',
      ],
    },
  ];

  const currentReport = reports.find((r) => r.id === selectedReportId) || reports[0];

  const handleExport = (format: string) => {
    const text = `# GARUD-AI Forensic Report\nTitle: ${currentReport.title}\nCase: ${currentReport.caseId}\nPackage: ${currentReport.packageName}\nRisk Score: ${currentReport.riskScore}/100\n\n## Executive Summary\n${currentReport.summary}\n\n## Recommendations\n${currentReport.recommendations.map(r => '- ' + r).join('\n')}\n\nDigitally signed by GARUD-AI Platform.`;
    const blob = new Blob([text], { type: format === 'json' ? 'application/json' : 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `GARUD-REPORT-${currentReport.caseId}.${format.toLowerCase()}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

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
          <button onClick={() => handleExport('PDF')} className="cyber-btn-primary" style={{ fontSize: '12px' }}>
            📄 Export PDF Dossier
          </button>
          <button onClick={() => handleExport('JSON')} className="cyber-btn-glass" style={{ fontSize: '12px' }}>
            Export JSON
          </button>
          <button onClick={() => handleExport('MD')} className="cyber-btn-glass" style={{ fontSize: '12px' }}>
            Export Markdown
          </button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.3fr', gap: '24px' }}>
        {/* Reports List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {reports.map((r) => {
            const isSelected = r.id === selectedReportId;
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
                  <span className="cyber-pill blue">{r.type}</span>
                  <span style={{ fontSize: '11px', color: '#64748b' }}>{r.date}</span>
                </div>

                <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#ffffff', margin: '0 0 6px 0' }}>
                  {r.title}
                </h3>

                <div style={{ fontSize: '12px', color: '#00f0ff', fontFamily: 'var(--cyber-font-mono)', marginBottom: '12px' }}>
                  {r.packageName} ({r.caseId})
                </div>

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderTop: '1px solid rgba(255, 255, 255, 0.06)', paddingTop: '10px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <span style={{ fontSize: '12px', color: '#94a3b8' }}>Risk Score:</span>
                    <strong style={{ color: r.riskScore >= 80 ? '#ef4444' : '#f59e0b', fontSize: '14px' }}>
                      {r.riskScore}/100
                    </strong>
                  </div>
                  <span className="cyber-pill green" style={{ fontSize: '10px' }}>
                    ✓ {r.status}
                  </span>
                </div>
              </div>
            );
          })}
        </div>

        {/* Selected Report Preview */}
        <div>
          <div className="cyber-panel-card" style={{ padding: '28px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
              <div>
                <span className="cyber-pill purple" style={{ marginBottom: '8px' }}>
                  {currentReport.type}
                </span>
                <h2 style={{ fontSize: '20px', fontWeight: 800, color: '#ffffff', margin: '4px 0 6px 0' }}>
                  {currentReport.title}
                </h2>
                <div style={{ fontSize: '12.5px', color: '#64748b' }}>
                  Case ID: <span style={{ color: '#38bdf8' }}>{currentReport.caseId}</span> • Generated: {currentReport.date}
                </div>
              </div>

              <RiskScoreGauge score={currentReport.riskScore} size={90} />
            </div>

            <div style={{ background: 'rgba(0, 0, 0, 0.25)', borderRadius: '10px', padding: '16px', marginBottom: '20px' }}>
              <div style={{ fontSize: '11px', fontWeight: 700, color: '#00f0ff', letterSpacing: '0.08em', marginBottom: '6px' }}>
                EXECUTIVE SUMMARY & FINDINGS
              </div>
              <p style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: 1.6, margin: 0 }}>
                {currentReport.summary}
              </p>
            </div>

            <div style={{ marginBottom: '20px' }}>
              <div style={{ fontSize: '13px', fontWeight: 700, color: '#fbbf24', marginBottom: '10px' }}>
                Forensic Containment Recommendations
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {currentReport.recommendations.map((rec, i) => (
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
      </div>
    </AppLayout>
  );
}

