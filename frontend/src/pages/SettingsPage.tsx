import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { AppLayout } from '../components/layout/AppLayout';
import { SettingsIcon, ShieldCheckIcon } from '../components/common/CyberIcons';

export function SettingsPage() {
  const { user, logout } = useAuth();
  const [activeSubTab, setActiveSubTab] = useState<'profile' | 'analysis' | 'notifications' | 'security'>('profile');
  const [notificationEmail, setNotificationEmail] = useState(true);
  const [autoRunStatic, setAutoRunStatic] = useState(true);
  const [autoRunCode, setAutoRunCode] = useState(true);
  const [mitreAutoMap, setMitreAutoMap] = useState(true);
  const [saved, setSaved] = useState(false);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  return (
    <AppLayout>
      <div style={{ marginBottom: '28px' }}>
        <h1 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
          Platform Settings & Operator Preferences
        </h1>
        <p style={{ fontSize: '14px', color: '#94a3b8', margin: '6px 0 0 0' }}>
          Configure forensic triage parameters, notification webhooks, investigator identity, and cryptographic keys.
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '240px 1fr', gap: '24px' }}>
        {/* Navigation Tabs */}
        <div className="cyber-panel-card" style={{ padding: '12px', height: 'fit-content' }}>
          {[
            { id: 'profile', label: 'Investigator Profile', icon: '👤' },
            { id: 'analysis', label: 'Analysis Engines', icon: '⚡' },
            { id: 'notifications', label: 'Notifications & Alerts', icon: '🔔' },
            { id: 'security', label: 'Security & Custody', icon: '🔒' },
          ].map((item) => (
            <button
              key={item.id}
              onClick={() => setActiveSubTab(item.id as any)}
              style={{
                width: '100%',
                display: 'flex',
                alignItems: 'center',
                gap: '10px',
                padding: '10px 12px',
                borderRadius: '8px',
                border: 'none',
                background: activeSubTab === item.id ? 'rgba(0, 240, 255, 0.12)' : 'transparent',
                color: activeSubTab === item.id ? '#00f0ff' : '#94a3b8',
                fontWeight: activeSubTab === item.id ? 700 : 500,
                fontSize: '13px',
                cursor: 'pointer',
                textAlign: 'left',
                marginBottom: '4px',
              }}
            >
              <span>{item.icon}</span>
              <span>{item.label}</span>
            </button>
          ))}
        </div>

        {/* Content Panel */}
        <div className="cyber-panel-card" style={{ padding: '28px' }}>
          {saved && (
            <div
              style={{
                background: 'rgba(16, 185, 129, 0.15)',
                border: '1px solid rgba(16, 185, 129, 0.35)',
                borderRadius: '8px',
                padding: '10px 14px',
                color: '#34d399',
                fontSize: '12.5px',
                marginBottom: '20px',
              }}
            >
              ✓ Settings successfully updated and applied.
            </div>
          )}

          {activeSubTab === 'profile' && (
            <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: '20px', maxWidth: '580px' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                Investigator Identity
              </h2>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '6px' }}>
                  Full Name
                </label>
                <input
                  type="text"
                  defaultValue={user.name}
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    borderRadius: '8px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '13px',
                    outline: 'none',
                    boxSizing: 'border-box',
                  }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '6px' }}>
                  Operator Email Address
                </label>
                <input
                  type="email"
                  disabled
                  value={user.email}
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    borderRadius: '8px',
                    background: 'rgba(0, 0, 0, 0.4)',
                    border: '1px solid rgba(255, 255, 255, 0.08)',
                    color: '#94a3b8',
                    fontSize: '13px',
                    outline: 'none',
                    boxSizing: 'border-box',
                  }}
                />
                <span style={{ fontSize: '11px', color: '#64748b', marginTop: '4px', display: 'block' }}>
                  Account provisioned in local PostgreSQL user directory.
                </span>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '6px' }}>
                  Forensic Role & Title
                </label>
                <input
                  type="text"
                  defaultValue={user.role}
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    borderRadius: '8px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '13px',
                    outline: 'none',
                    boxSizing: 'border-box',
                  }}
                />
              </div>

              <button type="submit" className="cyber-btn-primary" style={{ width: 'fit-content' }}>
                Save Profile Changes
              </button>
            </form>
          )}

          {activeSubTab === 'analysis' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                Analysis Engine Automation
              </h2>

              <label style={{ display: 'flex', alignItems: 'center', gap: '12px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={autoRunStatic}
                  onChange={(e) => setAutoRunStatic(e.target.checked)}
                  style={{ accentColor: '#00f0ff', width: '18px', height: '18px' }}
                />
                <div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                    Auto-Queue Static Decompilation
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                    Immediately trigger JADX and Apktool disassembly upon specimen intake.
                  </div>
                </div>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '12px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={autoRunCode}
                  onChange={(e) => setAutoRunCode(e.target.checked)}
                  style={{ accentColor: '#00f0ff', width: '18px', height: '18px' }}
                />
                <div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                    Auto-Run Evasion & Obfuscation Heuristics
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                    Scan classes for dynamic DexClassLoader, reflection, and root-detection hooks.
                  </div>
                </div>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '12px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={mitreAutoMap}
                  onChange={(e) => setMitreAutoMap(e.target.checked)}
                  style={{ accentColor: '#00f0ff', width: '18px', height: '18px' }}
                />
                <div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                    Automated MITRE ATT&CK Mobile v14.1 Mapping
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                    Correlate findings against adversarial tactics and technique matrices.
                  </div>
                </div>
              </label>

              <button onClick={() => setSaved(true)} className="cyber-btn-primary" style={{ width: 'fit-content', marginTop: '10px' }}>
                Update Engine Preferences
              </button>
            </div>
          )}

          {activeSubTab === 'notifications' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                Incident Notifications
              </h2>

              <label style={{ display: 'flex', alignItems: 'center', gap: '12px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={notificationEmail}
                  onChange={(e) => setNotificationEmail(e.target.checked)}
                  style={{ accentColor: '#00f0ff', width: '18px', height: '18px' }}
                />
                <div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#f8fafc' }}>
                    Email Triage Alerts for Critical Verdicts
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                    Send immediate alert when risk score exceeds 80/100.
                  </div>
                </div>
              </label>
            </div>
          )}

          {activeSubTab === 'security' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                Forensic Chain of Custody & Crypto Keys
              </h2>

              <div style={{ background: 'rgba(0, 0, 0, 0.3)', padding: '16px', borderRadius: '10px' }}>
                <div style={{ fontSize: '11px', color: '#64748b' }}>ARTIFACT ENCRYPTION KEY</div>
                <div style={{ fontSize: '13px', fontFamily: 'var(--cyber-font-mono)', color: '#00f0ff', marginTop: '4px' }}>
                  •••••••••••••••••••••••••••••••••••••••••••••••• [32-byte AES-256 Validated]
                </div>
              </div>

              <div style={{ background: 'rgba(0, 0, 0, 0.3)', padding: '16px', borderRadius: '10px' }}>
                <div style={{ fontSize: '11px', color: '#64748b' }}>JWT SIGNING KEY</div>
                <div style={{ fontSize: '13px', fontFamily: 'var(--cyber-font-mono)', color: '#10b981', marginTop: '4px' }}>
                  HS256 Active Session Verification [Key Provisioned]
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </AppLayout>
  );
}

