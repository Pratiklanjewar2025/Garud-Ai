import React from 'react';
import type { IntroStage } from './scene/CinematicScene';

interface IntroOverlayProps {
  stage: IntroStage;
  stageProgress: number;
  onSkip: () => void;
}

export const IntroOverlay: React.FC<IntroOverlayProps> = ({
  stage,
  onSkip,
}) => {
  const stageLabels: Record<IntroStage, string> = {
    'cube': 'SCENE 1/4 · SPECIMEN SECURITY CORE INGESTION',
    'analysis': 'SCENE 2/4 · HOLOGRAPHIC MALWARE HEURISTIC SCAN',
    'intelligence': 'SCENE 3/4 · AI CYBER-INTELLIGENCE NEURAL ENGINE',
    'logo-reveal': 'SCENE 4/4 · PLATFORM FORENSIC ATTESTATION',
  };

  return (
    <div
      className="intro-hud-overlay"
      style={{
        position: 'fixed',
        inset: 0,
        pointerEvents: 'none',
        zIndex: 40,
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        padding: '24px 32px',
      }}
      role="region"
      aria-label="Cinematic 3D Introduction"
    >
      {/* Top Header Row with Skip Button */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          width: '100%',
        }}
      >
        <div
          style={{
            fontFamily: 'Consolas, monospace',
            fontSize: '0.8rem',
            color: '#00f0ff',
            letterSpacing: '0.15em',
            textShadow: '0 0 10px rgba(0, 240, 255, 0.4)',
            background: 'rgba(5, 12, 28, 0.65)',
            padding: '6px 14px',
            borderRadius: '4px',
            border: '1px solid rgba(0, 240, 255, 0.25)',
          }}
        >
          {stageLabels[stage]}
        </div>

        <button
          type="button"
          className="skip-intro-btn"
          onClick={onSkip}
          style={{ pointerEvents: 'auto' }}
          aria-label="Skip 3D cinematic introduction and view landing page"
        >
          <span className="skip-intro-icon" aria-hidden="true">⏭</span>
          <span>Skip Intro</span>
        </button>
      </div>

      {/* Bottom Telemetry HUD Line */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'flex-end',
          width: '100%',
        }}
      >
        <div
          style={{
            fontFamily: 'Consolas, monospace',
            fontSize: '0.72rem',
            color: '#64748b',
            display: 'flex',
            gap: '16px',
          }}
        >
          <span>SYSTEM: GARUD-AI v1.0.0</span>
          <span>MODE: REALTIME THREE.JS WEBGL</span>
          <span>SHA-256: 4e9f...8a2b</span>
        </div>

        {/* Dynamic Progress Indicator */}
        <div
          style={{
            display: 'flex',
            gap: '6px',
            alignItems: 'center',
          }}
        >
          {(['cube', 'analysis', 'intelligence', 'logo-reveal'] as IntroStage[]).map((s, idx) => (
            <div
              key={s}
              style={{
                width: stage === s ? '28px' : '8px',
                height: '4px',
                borderRadius: '2px',
                backgroundColor:
                  stage === s
                    ? '#00f0ff'
                    : idx < ['cube', 'analysis', 'intelligence', 'logo-reveal'].indexOf(stage)
                    ? '#0284c7'
                    : '#1e293b',
                transition: 'all 0.3s ease',
                boxShadow: stage === s ? '0 0 8px #00f0ff' : 'none',
              }}
            />
          ))}
        </div>
      </div>
    </div>
  );
};
