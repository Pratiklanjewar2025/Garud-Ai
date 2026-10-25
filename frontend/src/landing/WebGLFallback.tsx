import React from 'react';
import garudLogo from '../assets/logo.png';

interface WebGLFallbackProps {
  onNavigateToApp: () => void;
}

export const WebGLFallback: React.FC<WebGLFallbackProps> = ({ onNavigateToApp }) => {
  return (
    <div
      className="webgl-fallback-container"
      style={{
        position: 'absolute',
        inset: 0,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'radial-gradient(circle at 65% 45%, #0d1527 0%, #050811 85%)',
        zIndex: 1,
      }}
      role="img"
      aria-label="GARUD-AI Specimen Analysis Environment"
    >
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          gap: '20px',
          padding: '24px',
          maxWidth: '480px',
          textAlign: 'center',
        }}
      >
        <img
          src={garudLogo}
          alt="GARUD-AI Platform"
          style={{
            maxWidth: '320px',
            width: '100%',
            height: 'auto',
            filter: 'drop-shadow(0 0 25px rgba(0, 240, 255, 0.35))',
          }}
        />
        <div
          style={{
            fontFamily: 'Consolas, monospace',
            fontSize: '0.9rem',
            color: '#00f0ff',
            letterSpacing: '0.12em',
          }}
        >
          [ ACCESSIBILITY MODE: DETERMINISTIC WORKSPACE ]
        </div>
        <p style={{ color: '#94a3b8', fontSize: '0.95rem', lineHeight: '1.5' }}>
          Autonomous Android APK reverse engineering, deterministic 0–100 risk scoring, and evidence-grounded MITRE ATT&CK forensic analysis.
        </p>
        <button
          type="button"
          className="btn-primary-cta"
          onClick={onNavigateToApp}
          style={{ marginTop: '12px' }}
        >
          Launch Investigator Platform →
        </button>
      </div>
    </div>
  );
};

