import React from 'react';
import { HeroBinaryMobile } from './HeroBinaryMobile';

interface LandingHeroProps {
  onNavigateToApp: () => void;
  onExploreCapabilities: () => void;
  mouse?: { x: number; y: number };
  isRevealing?: boolean;
}

export const LandingHero: React.FC<LandingHeroProps> = ({
  onNavigateToApp,
  onExploreCapabilities,
  mouse,
  isRevealing = true,
}) => {
  return (
    <section className="landing-hero-section" aria-labelledby="hero-main-heading">
      <div className="hero-content-wrapper">
        {/* Left Column: Hero Copy & Telemetry */}
        <div className="hero-copy-column">
          {/* Status Eyebrow Badge */}
          <div className="hero-eyebrow-badge" role="status">
            <span className="status-dot-pulse" aria-hidden="true" />
            <span>AUTONOMOUS ANDROID MALWARE INVESTIGATION</span>
          </div>

          {/* Primary Headline */}
          <h1 id="hero-main-heading" className="hero-headline">
            Decode the APK. <br />
            <span className="headline-highlight">Reveal the Threat.</span>
          </h1>

          {/* Supporting Subtitle */}
          <p className="hero-description">
            GARUD-AI is an AI-powered Android APK investigation platform combining malware analysis, 
            threat intelligence, forensic evidence and explainable AI investigation. Built for 
            digital forensics units, SOC tier-3 teams, and cyber defense operations.
          </p>

          {/* Action Button Group */}
          <div className="hero-cta-group">
            <button
              type="button"
              className="btn-primary-cta"
              onClick={onNavigateToApp}
              aria-label="Launch investigator platform"
            >
              <span>Launch Platform</span>
              <span aria-hidden="true">→</span>
            </button>

            <button
              type="button"
              className="btn-secondary-cta"
              onClick={onExploreCapabilities}
              aria-label="Explore platform forensic capabilities"
            >
              <span>Explore Capabilities</span>
              <span aria-hidden="true">↓</span>
            </button>
          </div>

          {/* Forensic Telemetry Strip */}
          <div id="telemetry" className="hero-telemetry-strip" aria-label="Core forensic guarantees">
            <div className="telemetry-item">
              <span className="telemetry-metric">
                <span className="telemetry-metric-dot" aria-hidden="true" />
                Deterministic 0–100 Score
              </span>
              <span className="telemetry-desc">
                Math-grounded risk scoring with zero hallucinated verdicts.
              </span>
            </div>

            <div className="telemetry-item">
              <span className="telemetry-metric">
                <span className="telemetry-metric-dot" aria-hidden="true" />
                MITRE ATT&CK Mobile v14.1
              </span>
              <span className="telemetry-desc">
                Automated adversarial TTP correlation & technique mapping.
              </span>
            </div>

            <div className="telemetry-item">
              <span className="telemetry-metric">
                <span className="telemetry-metric-dot" aria-hidden="true" />
                pgvector Malware DNA
              </span>
              <span className="telemetry-desc">
                64-D behavioral embedding & campaign cluster similarity.
              </span>
            </div>

            <div className="telemetry-item">
              <span className="telemetry-metric">
                <span className="telemetry-metric-dot" aria-hidden="true" />
                Court-Admissible Dossiers
              </span>
              <span className="telemetry-desc">
                Cryptographic SHA-256 Merkle chain of custody for Law Enforcement.
              </span>
            </div>
          </div>
        </div>

        {/* Right Column: Binary Android Smartphone Holographic Video Experience */}
        <div className="hero-smartphone-zone" aria-label="Holographic Android Smartphone Specimen">
          {isRevealing && <HeroBinaryMobile />}
        </div>
      </div>
    </section>
  );
};
