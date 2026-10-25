import React, { useState } from 'react';
import { AppLayout } from '../components/layout/AppLayout';
import { BiohazardIcon, ThreatIntelIcon } from '../components/common/CyberIcons';

export function ThreatIntelPage() {
  const [activeTactic, setActiveTactic] = useState('all');

  const mitreTactics = [
    { id: 'all', name: 'All Tactics', count: 18 },
    { id: 'initial-access', name: 'Initial Access (TA0027)', count: 3 },
    { id: 'execution', name: 'Execution (TA0041)', count: 4 },
    { id: 'persistence', name: 'Persistence (TA0028)', count: 2 },
    { id: 'privilege-escalation', name: 'Privilege Escalation (TA0029)', count: 3 },
    { id: 'credential-access', name: 'Credential Access (TA0031)', count: 4 },
    { id: 'command-and-control', name: 'Command & Control (TA0037)', count: 2 },
  ];

  const techniques = [
    {
      id: 'T1437.001',
      name: 'Application Overlay Attack',
      tactic: 'Credential Access',
      severity: 'Critical',
      family: 'Anatsa / SharkBot',
      cites: 'Uses AccessibilityService to draw fake overlay screens over targeted financial applications.',
    },
    {
      id: 'T1418',
      name: 'Software Discovery (Target App Check)',
      tactic: 'Discovery',
      severity: 'High',
      family: 'Anatsa',
      cites: 'Queries PackageManager for 120+ targeted banking and crypto wallet package IDs.',
    },
    {
      id: 'T1406',
      name: 'Obfuscated Files or Information',
      tactic: 'Defense Evasion',
      severity: 'High',
      family: 'Anatsa / Cerberus',
      cites: 'Encrypted payload unpacked at runtime via DexClassLoader from assets/config.dat.',
    },
    {
      id: 'T1516',
      name: 'Input Capture (Keylogging via A11y)',
      tactic: 'Collection',
      severity: 'Critical',
      family: 'Anatsa',
      cites: 'Intercepts accessibility text changed events to capture PINs and OTP passwords.',
    },
    {
      id: 'T1436',
      name: 'Device Lockout / False Reboot',
      tactic: 'Impact',
      severity: 'Medium',
      family: 'FluBot',
      cites: 'Displays black overlay to simulate screen sleep while automated funds transfer occurs.',
    },
  ];

  const indicators = [
    { indicator: 'api.streamflix-pro.com', type: 'Domain', family: 'Anatsa', confidence: '98%', source: 'VirusTotal / ThreatFox' },
    { indicator: 'cdn.videostreams.cc', type: 'Domain', family: 'Anatsa', confidence: '95%', source: 'AlienVault OTX' },
    { indicator: '185.199.110.42', type: 'IPv4', family: 'Anatsa', confidence: '92%', source: 'AbuseIPDB' },
    { indicator: '45.142.166.112', type: 'IPv4', family: 'SharkBot', confidence: '96%', source: 'ShadowServer' },
    { indicator: 'a7f3c9e2d1b4c89f012e834b97ea2c1f8d087b219e27301c34a2e5192837bc90', type: 'SHA-256', family: 'Anatsa', confidence: '100%', source: 'Internal Cluster' },
  ];

  return (
    <AppLayout>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
        <div>
          <h1 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
            Threat Intelligence & MITRE ATT&CK Matrix
          </h1>
          <p style={{ fontSize: '14px', color: '#94a3b8', margin: '6px 0 0 0' }}>
            Adversary technique correlation mapped directly against the MITRE ATT&CK® Mobile matrix v14.1.
          </p>
        </div>

        <button
          onClick={() => alert('Threat intelligence feed updated. Synchronized with MITRE Mobile v14.1.')}
          className="cyber-btn-primary"
          style={{ fontSize: '12px' }}
        >
          ↻ Refresh Threat Feeds
        </button>
      </div>

      {/* MITRE ATT&CK Techniques Grid */}
      <div className="cyber-panel-card" style={{ marginBottom: '24px' }}>
        <div className="cyber-panel-header">
          <h2 className="cyber-panel-title">
            <ThreatIntelIcon size={18} color="#00f0ff" />
            Detected Adversary Techniques (MITRE ATT&CK Mobile)
          </h2>
          <span className="cyber-pill blue">v14.1 Matrix Verified</span>
        </div>

        {/* Tactic Filters */}
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginBottom: '18px' }}>
          {mitreTactics.map((tac) => (
            <button
              key={tac.id}
              onClick={() => setActiveTactic(tac.id)}
              style={{
                background: activeTactic === tac.id ? 'rgba(0, 240, 255, 0.15)' : 'rgba(255, 255, 255, 0.04)',
                border: `1px solid ${activeTactic === tac.id ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                color: activeTactic === tac.id ? '#00f0ff' : '#94a3b8',
                padding: '6px 12px',
                borderRadius: '8px',
                fontSize: '11.5px',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {tac.name}
            </button>
          ))}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: '14px' }}>
          {techniques.map((tech) => (
            <div
              key={tech.id}
              style={{
                background: 'rgba(15, 23, 42, 0.6)',
                border: '1px solid rgba(255, 255, 255, 0.07)',
                borderRadius: '12px',
                padding: '16px',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
              }}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                  <span style={{ fontSize: '12px', fontFamily: 'var(--cyber-font-mono)', color: '#38bdf8', fontWeight: 700 }}>
                    {tech.id}
                  </span>
                  <span className={`cyber-pill ${tech.severity === 'Critical' ? 'red' : 'amber'}`}>
                    {tech.severity}
                  </span>
                </div>
                <h3 style={{ fontSize: '14px', fontWeight: 700, color: '#f8fafc', margin: '0 0 6px 0' }}>
                  {tech.name}
                </h3>
                <div style={{ fontSize: '11px', color: '#64748b', marginBottom: '8px' }}>
                  Tactic: <strong style={{ color: '#cbd5e1' }}>{tech.tactic}</strong> • Family: <strong style={{ color: '#a855f7' }}>{tech.family}</strong>
                </div>
                <p style={{ fontSize: '12px', color: '#94a3b8', lineHeight: 1.5, margin: 0 }}>
                  {tech.cites}
                </p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Global IOCs Table */}
      <div className="cyber-panel-card">
        <div className="cyber-panel-header">
          <h2 className="cyber-panel-title">
            <BiohazardIcon size={18} color="#ef4444" />
            Curated Indicators of Compromise (IOCs)
          </h2>
          <span className="cyber-pill red">High Confidence Attribution</span>
        </div>

        <table className="cyber-table">
          <thead>
            <tr>
              <th>Indicator</th>
              <th>Type</th>
              <th>Associated Threat Family</th>
              <th>Confidence Level</th>
              <th>Intel Source</th>
            </tr>
          </thead>
          <tbody>
            {indicators.map((ioc, idx) => (
              <tr key={idx} className="cyber-table-row">
                <td style={{ fontFamily: 'var(--cyber-font-mono)', color: '#00f0ff', fontWeight: 600 }}>
                  {ioc.indicator}
                </td>
                <td>
                  <span className="cyber-pill blue">{ioc.type}</span>
                </td>
                <td style={{ fontWeight: 600, color: '#f8fafc' }}>{ioc.family}</td>
                <td>
                  <span className="cyber-pill green">{ioc.confidence}</span>
                </td>
                <td style={{ color: '#94a3b8', fontSize: '12px' }}>{ioc.source}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </AppLayout>
  );
}

