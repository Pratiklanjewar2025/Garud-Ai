import React, { useState } from 'react';
import { AppLayout } from '../components/layout/AppLayout';
import { DigitalTwinIcon } from '../components/common/CyberIcons';

export function DigitalTwinPage() {
  const [selectedScreen, setSelectedScreen] = useState('screen-overlay');
  const [isPlaying, setIsPlaying] = useState(false);

  const screens = [
    {
      id: 'screen-splash',
      title: 'Splash / Loading',
      activity: 'com.streamflix.pro.SplashActivity',
      threat: 'None',
      trigger: 'Application Start',
    },
    {
      id: 'screen-permission',
      title: 'Deceptive Permission Prompt',
      activity: 'com.streamflix.pro.AccessibilityConsentActivity',
      threat: 'Deceptive Accessibility Request',
      trigger: 'OnCreate',
    },
    {
      id: 'screen-overlay',
      title: 'Malicious Overlay Screen',
      activity: 'com.streamflix.pro.OverlayService [SYSTEM_ALERT_WINDOW]',
      threat: 'Phishing Credential Intercept',
      trigger: 'Target App Foreground Detect',
    },
    {
      id: 'screen-exfil',
      title: 'Background C2 Payload Loader',
      activity: 'com.streamflix.pro.DexSyncWorker',
      threat: 'Encrypted DEX Execution',
      trigger: 'AlarmManager Periodic',
    },
  ];

  const timelineEvents = [
    { time: '00:00:01', event: 'App Process Spawned', detail: 'PID 14201 instantiated with isolated UID 10182.' },
    { time: '00:00:03', event: 'Permission Hijack Attempt', detail: 'Deceptive system dialogue displayed simulating Google Play Service update.' },
    { time: '00:00:07', event: 'Accessibility Service Hooked', detail: 'AccessibilityService.onAccessibilityEvent intercepting keystrokes and node views.' },
    { time: '00:00:12', event: 'Overlay Screen Rendered', detail: 'SYSTEM_ALERT_WINDOW rendered matching com.retailbank.mobile package dimensions.' },
    { time: '00:00:16', event: 'Sensitive Data Exfiltrated', detail: 'POST to https://api.streamflix-pro.com/api/v1/telemetry with intercepted credentials.' },
  ];

  const handleReplayToggle = () => {
    setIsPlaying(!isPlaying);
  };

  return (
    <AppLayout>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
        <div>
          <h1 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
            APK Digital Twin Environment
          </h1>
          <p style={{ fontSize: '14px', color: '#94a3b8', margin: '6px 0 0 0' }}>
            Model-guided UI state graph exploration and dynamic interaction replay simulation.
          </p>
        </div>

        <button
          onClick={handleReplayToggle}
          className="cyber-btn-primary"
          style={{ fontSize: '13px' }}
        >
          {isPlaying ? '⏸ Pause Simulation' : '▶ Replay Interaction Trace'}
        </button>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.6fr', gap: '24px' }}>
        {/* Device Mockup Display */}
        <div className="cyber-panel-card" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', padding: '32px' }}>
          <div style={{ fontSize: '12px', fontWeight: 700, color: '#00f0ff', letterSpacing: '0.08em', marginBottom: '16px' }}>
            VIRTUAL ANDROID SANDBOX (EMULATOR VIEW)
          </div>

          {/* Smartphone Frame Mockup */}
          <div
            style={{
              width: '280px',
              height: '560px',
              borderRadius: '36px',
              background: '#02050c',
              border: '3px solid #1e293b',
              boxShadow: '0 0 35px rgba(0, 240, 255, 0.25), inset 0 0 15px rgba(0, 0, 0, 0.8)',
              position: 'relative',
              overflow: 'hidden',
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            {/* Top Speaker / Camera Notch */}
            <div
              style={{
                width: '90px',
                height: '18px',
                background: '#0f172a',
                borderRadius: '0 0 10px 10px',
                margin: '0 auto',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '8px',
              }}
            >
              <div style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#1e293b' }} />
              <div style={{ width: '28px', height: '3px', borderRadius: '2px', background: '#334155' }} />
            </div>

            {/* Screen Content */}
            <div
              style={{
                flex: 1,
                padding: '20px 16px',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                background:
                  selectedScreen === 'screen-overlay'
                    ? 'linear-gradient(180deg, #180808 0%, #0c0404 100%)'
                    : 'linear-gradient(180deg, #071325 0%, #030814 100%)',
              }}
            >
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10px', color: '#64748b' }}>
                  <span>14:32</span>
                  <span>5G • 98%</span>
                </div>

                <div style={{ textAlign: 'center', marginTop: '24px' }}>
                  <div
                    style={{
                      width: '44px',
                      height: '44px',
                      borderRadius: '12px',
                      background: 'rgba(239, 68, 68, 0.2)',
                      border: '1px solid rgba(239, 68, 68, 0.4)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      margin: '0 auto 10px auto',
                      color: '#ef4444',
                    }}
                  >
                    ⚠️
                  </div>
                  <div style={{ fontSize: '13px', fontWeight: 800, color: '#ffffff' }}>
                    {selectedScreen === 'screen-overlay' ? 'Authentication Required' : 'StreamFlix Pro'}
                  </div>
                  <div style={{ fontSize: '10px', color: '#94a3b8', marginTop: '4px' }}>
                    {selectedScreen === 'screen-overlay'
                      ? 'Confirm your banking PIN to verify playback license'
                      : 'Loading media streams...'}
                  </div>
                </div>

                {selectedScreen === 'screen-overlay' && (
                  <div style={{ marginTop: '24px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <input
                      disabled
                      placeholder="Enter 6-digit PIN"
                      value="••••••"
                      style={{
                        width: '100%',
                        padding: '8px',
                        background: 'rgba(255, 255, 255, 0.05)',
                        border: '1px solid rgba(239, 68, 68, 0.4)',
                        borderRadius: '6px',
                        color: '#f87171',
                        textAlign: 'center',
                        fontSize: '12px',
                        boxSizing: 'border-box',
                      }}
                    />
                    <button
                      disabled
                      style={{
                        padding: '8px',
                        background: '#ef4444',
                        color: '#fff',
                        border: 'none',
                        borderRadius: '6px',
                        fontSize: '11px',
                        fontWeight: 700,
                      }}
                    >
                      Authorize Verification
                    </button>
                  </div>
                )}
              </div>

              {/* Security Guard Overlay Flag */}
              <div
                style={{
                  background: 'rgba(239, 68, 68, 0.15)',
                  border: '1px solid rgba(239, 68, 68, 0.35)',
                  borderRadius: '6px',
                  padding: '6px 8px',
                  fontSize: '9px',
                  color: '#fca5a5',
                  textAlign: 'center',
                }}
              >
                [FLAGGED] Fake Overlay Injected by Accessibility Hook
              </div>
            </div>

            {/* Bottom Navigation Pill */}
            <div style={{ height: '16px', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <div style={{ width: '70px', height: '3px', borderRadius: '2px', background: '#475569' }} />
            </div>
          </div>
        </div>

        {/* State Graph and Event Timeline */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Discovered States Card */}
          <div className="cyber-panel-card">
            <h2 className="cyber-panel-title" style={{ marginBottom: '14px' }}>
              <DigitalTwinIcon size={18} color="#00f0ff" />
              Traversed UI State Graph
            </h2>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {screens.map((s) => (
                <div
                  key={s.id}
                  onClick={() => setSelectedScreen(s.id)}
                  style={{
                    background: selectedScreen === s.id ? 'rgba(0, 240, 255, 0.12)' : 'rgba(15, 23, 42, 0.6)',
                    border: `1px solid ${selectedScreen === s.id ? '#00f0ff' : 'rgba(255, 255, 255, 0.06)'}`,
                    borderRadius: '10px',
                    padding: '12px 14px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc' }}>{s.title}</div>
                    <div style={{ fontSize: '11px', color: '#64748b', fontFamily: 'var(--cyber-font-mono)', marginTop: '2px' }}>
                      {s.activity}
                    </div>
                  </div>

                  <div style={{ textAlign: 'right' }}>
                    <span className={`cyber-pill ${s.threat === 'None' ? 'green' : 'red'}`} style={{ fontSize: '10px' }}>
                      {s.threat}
                    </span>
                    <div style={{ fontSize: '10px', color: '#64748b', marginTop: '4px' }}>Trigger: {s.trigger}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Behavior Timeline Card */}
          <div className="cyber-panel-card">
            <h2 className="cyber-panel-title" style={{ marginBottom: '14px' }}>
              Runtime Telemetry Trace
            </h2>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {timelineEvents.map((ev, i) => (
                <div key={i} style={{ display: 'flex', gap: '14px', alignItems: 'flex-start' }}>
                  <span
                    style={{
                      fontFamily: 'var(--cyber-font-mono)',
                      fontSize: '11px',
                      color: '#00f0ff',
                      padding: '2px 6px',
                      background: 'rgba(0, 240, 255, 0.08)',
                      borderRadius: '4px',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {ev.time}
                  </span>
                  <div>
                    <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#f8fafc' }}>{ev.event}</div>
                    <div style={{ fontSize: '11.5px', color: '#94a3b8', marginTop: '2px' }}>{ev.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </AppLayout>
  );
}

