import React from 'react';
import garudLogo from '../assets/logo.png';

interface LandingFooterProps {
  onNavigateToApp: () => void;
  onReplayIntro: () => void;
}

export const LandingFooter: React.FC<LandingFooterProps> = ({
  onNavigateToApp,
  onReplayIntro,
}) => {
  return (
    <footer className="garud-landing-footer" role="contentinfo">
      <div className="footer-top-row">
        {/* Brand Column */}
        <div className="footer-brand-col">
          <a href="/" className="footer-logo-link" aria-label="GARUD-AI Homepage">
            <img src={garudLogo} alt="GARUD-AI" className="footer-logo-img" />
          </a>
          <p className="footer-brand-desc">
            Autonomous Android APK malware analysis, deterministic risk scoring, and evidence-grounded digital forensics platform.
          </p>
          <div className="footer-status-pill">
            <span className="status-live-dot" aria-hidden="true" />
            <span>OPERATIONAL · v1.0.0-RELEASE</span>
          </div>
        </div>

        {/* Quick Links Column */}
        <div className="footer-nav-col">
          <h4 className="footer-col-heading">PLATFORM</h4>
          <ul className="footer-links-list">
            <li><a href="#features">Problem Statements (PS1–PS6)</a></li>
            <li><a href="#innovations">8 Research Innovations (USPs)</a></li>
            <li><a href="#how-it-works">5-Stage Analysis Pipeline</a></li>
            <li><a href="#about">Forensic Integrity & Specs</a></li>
          </ul>
        </div>

        {/* Investigator Access Column */}
        <div className="footer-action-col">
          <h4 className="footer-col-heading">INVESTIGATOR ACCESS</h4>
          <p className="footer-action-desc">
            Authorized forensic triage console for SOC analysts and law enforcement personnel.
          </p>
          <div className="footer-btns-wrap">
            <button
              type="button"
              className="btn-primary-cta footer-launch-btn"
              onClick={onNavigateToApp}
              title="Launch investigator login"
            >
              <span>Launch Platform</span>
              <span aria-hidden="true">→</span>
            </button>

            <button
              type="button"
              className="btn-replay-secondary"
              onClick={onReplayIntro}
              title="Replay cinematic 3D introduction"
            >
              <span aria-hidden="true">↺</span> Replay 3D Intro
            </button>
          </div>
        </div>
      </div>

      <div className="footer-bottom-row">
        <div className="footer-copy">
          GARUD-AI © 2026 · Autonomous Mobile Malware Investigation & Forensic Triage. All rights reserved.
        </div>
        <div className="footer-attestation">
          <span>Court-Admissible Evidence Custody</span>
          <span className="bullet-sep">·</span>
          <span>MITRE ATT&CK Mobile v14.1 Compliant</span>
          <span className="bullet-sep">·</span>
          <span>Air-Gapped Local Inference</span>
        </div>
      </div>
    </footer>
  );
};

