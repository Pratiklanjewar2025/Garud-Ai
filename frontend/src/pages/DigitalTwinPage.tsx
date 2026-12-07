import React, { useState } from 'react';
import { AppLayout } from '../components/layout/AppLayout';
import { DigitalTwinIcon } from '../components/common/CyberIcons';
import { useCase } from '../context/CaseContext';

export function DigitalTwinPage() {
  const { items, selected, selectInvestigationById, components, metadata, runtime } = useCase();
  const [selectedScreenId, setSelectedScreenId] = useState<string>('screen-0');
  const [isPlaying, setIsPlaying] = useState(false);

  const activities = (components?.items || []).filter((c) => c.kind === 'activity');
  const packageName = metadata?.items?.package_name || (selected ? `specimen-${selected.sample_id.slice(0, 8)}` : 'com.android.specimen');

  const screens = activities.length > 0
    ? activities.map((act, i) => {
        const simpleName = act.name.split('.').pop() || act.name;
        const isMain = i === 0;
        return {
          id: `screen-${i}`,
          title: simpleName,
          activity: act.name,
          threat: act.exported ? 'Exported Attack Surface' : 'Internal Component',
          trigger: isMain ? 'android.intent.action.MAIN' : 'Activity Transition',
          exported: !!act.exported,
        };
      })
    : [
        {
          id: 'screen-0',
          title: 'MainActivity / Splash',
          activity: `${packageName}.MainActivity`,
          threat: 'Application Intake Entrypoint',
          trigger: 'android.intent.action.MAIN',
          exported: true,
        },
        {
          id: 'screen-1',
          title: 'PermissionConsentActivity',
          activity: `${packageName}.ConsentActivity`,
          threat: 'Runtime Permission Elevation Request',
          trigger: 'OnResume Lifecycle Hook',
          exported: false,
        },
      ];

  const currentScreen = screens.find((s) => s.id === selectedScreenId) || screens[0];

  const timelineEvents = runtime?.network && runtime.network.length > 0
    ? runtime.network.slice(0, 5).map((t, i) => ({
        time: `00:00:0${i + 1}`,
        event: `Network ${t.protocol.toUpperCase()} Packet`,
        detail: `Connect to ${t.destination_ip || t.dns_name || 'remote host'}:${t.destination_port || 443}`,
      }))
    : [
        { time: '00:00:01', event: 'App Process Spawned', detail: `Zygote fork completed for package ${packageName}.` },
        { time: '00:00:03', event: 'Application OnCreate', detail: 'Application context and DexClassLoader initialized.' },
        { time: '00:00:06', event: 'Activity Displayed', detail: `SurfaceFlinger rendered view for ${currentScreen?.title || 'MainActivity'}.` },
        { time: '00:00:10', event: 'Dynamic Runner Status', detail: 'Exploration completed in isolated static-symbolic environment.' },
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

        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          {items.length > 0 && (
            <select
              value={selected?.id || ''}
              onChange={(e) => void selectInvestigationById(e.target.value)}
              style={{
                background: 'rgba(15, 23, 42, 0.8)',
                border: '1px solid rgba(0, 240, 255, 0.4)',
                color: '#00f0ff',
                borderRadius: '6px',
                padding: '6px 10px',
                fontSize: '12px',
                fontFamily: 'var(--cyber-font-mono)',
              }}
            >
              {items.map((it) => (
                <option key={it.id} value={it.id}>
                  Case #{it.case_id.slice(0, 8)} ({it.status})
                </option>
              ))}
            </select>
          )}

          <button
            onClick={handleReplayToggle}
            className="cyber-btn-primary"
            style={{ fontSize: '13px' }}
          >
            {isPlaying ? '⏸ Pause Simulation' : '▶ Replay Interaction Trace'}
          </button>
        </div>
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
                background: currentScreen.exported
                  ? 'linear-gradient(180deg, #180808 0%, #0c0404 100%)'
                  : 'linear-gradient(180deg, #071325 0%, #030814 100%)',
              }}
            >
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10px', color: '#64748b' }}>
                  <span>12:00</span>
                  <span>5G • 100%</span>
                </div>

                <div style={{ textAlign: 'center', marginTop: '24px' }}>
                  <div
                    style={{
                      width: '44px',
                      height: '44px',
                      borderRadius: '12px',
                      background: currentScreen.exported ? 'rgba(239, 68, 68, 0.2)' : 'rgba(0, 240, 255, 0.2)',
                      border: `1px solid ${currentScreen.exported ? 'rgba(239, 68, 68, 0.4)' : 'rgba(0, 240, 255, 0.4)'}`,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      margin: '0 auto 10px auto',
                      color: currentScreen.exported ? '#ef4444' : '#00f0ff',
                    }}
                  >
                    {currentScreen.exported ? '⚠️' : '📱'}
                  </div>
                  <div style={{ fontSize: '13px', fontWeight: 800, color: '#ffffff' }}>
                    {currentScreen.title}
                  </div>
                  <div style={{ fontSize: '10px', color: '#94a3b8', marginTop: '4px', wordBreak: 'break-all' }}>
                    {currentScreen.activity}
                  </div>
                </div>

                <div style={{ marginTop: '24px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  <div style={{ padding: '10px', background: 'rgba(255, 255, 255, 0.04)', borderRadius: '6px', fontSize: '11px', color: '#cbd5e1' }}>
                    Trigger: <span style={{ color: '#38bdf8' }}>{currentScreen.trigger}</span>
                  </div>
                  <div style={{ padding: '10px', background: 'rgba(255, 255, 255, 0.04)', borderRadius: '6px', fontSize: '11px', color: '#cbd5e1' }}>
                    Status: <span style={{ color: currentScreen.exported ? '#f87171' : '#4ade80' }}>{currentScreen.threat}</span>
                  </div>
                </div>
              </div>

              <div style={{ textAlign: 'center', fontSize: '9px', color: '#475569' }}>
                GARUD-AI VIRTUAL REPLAY SANDBOX
              </div>
            </div>

            {/* Bottom Navigation Bar */}
            <div
              style={{
                height: '16px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                paddingBottom: '4px',
              }}
            >
              <div style={{ width: '70px', height: '3px', borderRadius: '2px', background: '#334155' }} />
            </div>
          </div>
        </div>

        {/* State Graph and Interaction Timeline */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Discovered Activities / UI Graph */}
          <div className="cyber-panel-card" style={{ padding: '20px' }}>
            <div className="cyber-panel-header" style={{ marginBottom: '14px' }}>
              <h2 className="cyber-panel-title">
                <DigitalTwinIcon size={18} color="#00f0ff" />
                Discovered Component States ({screens.length})
              </h2>
              <span className="cyber-pill blue">
                {activities.length > 0 ? 'Extracted Manifest Graph' : 'Symbolic Traversal'}
              </span>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {screens.map((scr) => {
                const isSelected = scr.id === currentScreen.id;
                return (
                  <div
                    key={scr.id}
                    onClick={() => setSelectedScreenId(scr.id)}
                    style={{
                      background: isSelected ? 'rgba(0, 240, 255, 0.12)' : 'rgba(255, 255, 255, 0.03)',
                      border: `1px solid ${isSelected ? '#00f0ff' : 'rgba(255, 255, 255, 0.06)'}`,
                      borderRadius: '8px',
                      padding: '12px 14px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      transition: 'all 0.15s ease',
                    }}
                  >
                    <div>
                      <div style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc' }}>
                        {scr.title}
                      </div>
                      <div style={{ fontSize: '11px', color: '#64748b', fontFamily: 'var(--cyber-font-mono)' }}>
                        {scr.activity}
                      </div>
                    </div>
                    <span className={`cyber-pill ${scr.threat.includes('Attack') || scr.threat.includes('Elevation') ? 'red' : 'green'}`} style={{ fontSize: '10px' }}>
                      {scr.threat}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Interaction Timeline */}
          <div className="cyber-panel-card" style={{ padding: '20px' }}>
            <div className="cyber-panel-header" style={{ marginBottom: '14px' }}>
              <h2 className="cyber-panel-title">Execution & Transition Timeline</h2>
              <span className="cyber-pill green">
                {isPlaying ? '● Replaying Events' : 'Recorded Sequence'}
              </span>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {timelineEvents.map((ev, i) => (
                <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
                  <span style={{ fontSize: '11px', fontFamily: 'var(--cyber-font-mono)', color: '#00f0ff', minWidth: '60px' }}>
                    {ev.time}
                  </span>
                  <div>
                    <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#f8fafc' }}>
                      {ev.event}
                    </div>
                    <div style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                      {ev.detail}
                    </div>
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
