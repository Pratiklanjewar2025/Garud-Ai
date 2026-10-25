import React from 'react';

interface AboutSectionProps {
  onNavigateToApp: () => void;
}

export const AboutSection: React.FC<AboutSectionProps> = ({ onNavigateToApp }) => {
  return (
    <section id="about" className="landing-section about-section" aria-labelledby="about-heading">
      <div className="section-container">
        <div className="about-grid">
          {/* Left Column: Mission & Defense Architecture */}
          <div className="about-content-col">
            <div className="section-eyebrow">FORENSIC INTEGRITY & PURPOSE</div>
            <h2 id="about-heading" className="section-title">
              Engineered for Law Enforcement & SOC Tier-3 Investigations
            </h2>
            <p className="about-lead">
              Modern Android malware employs advanced evasion — reflective dynamic class loading, 
              accessibility service hijacking, emulator detection, and encrypted C2 command channels. 
              Traditional automated scanners produce noisy, hallucinated verdicts that fail in court.
            </p>
            <p className="about-body">
              <strong>GARUD-AI</strong> replaces heuristic guesswork with deterministic mathematical analysis, 
              64-D behavioral DNA vectors, and a 5-node agentic investigation pipeline. Every claim is strictly 
              cross-referenced against verifiable bytecode locators, cryptographic SHA-256 hashes, and 
              MITRE ATT&CK Mobile v14.1 tactics.
            </p>

            <div className="about-guarantees">
              <div className="guarantee-item">
                <span className="guarantee-icon" aria-hidden="true">🛡️</span>
                <div>
                  <strong>Zero-Leakage Local AI</strong>
                  <p>Inference executes via local Ollama models and internal pgvector stores — sensitive APK artifacts never leave your controlled network.</p>
                </div>
              </div>

              <div className="guarantee-item">
                <span className="guarantee-icon" aria-hidden="true">⚖️</span>
                <div>
                  <strong>Courtroom-Admissible Chain of Custody</strong>
                  <p>Append-only Merkle evidence trees log every inspection event with timestamped SHA-256 signatures for judicial provenance.</p>
                </div>
              </div>

              <div className="guarantee-item">
                <span className="guarantee-icon" aria-hidden="true">📊</span>
                <div>
                  <strong>Mathematical Coverage Denominator</strong>
                  <p>Coverage% = Succeeded / (Attempted + Available + Unsupported) ensures investigation blind spots are never obscured.</p>
                </div>
              </div>
            </div>

            <div className="about-action-wrap">
              <button
                type="button"
                className="btn-primary-cta"
                onClick={onNavigateToApp}
                aria-label="Launch investigator console"
              >
                <span>Launch Investigator Console</span>
                <span aria-hidden="true">→</span>
              </button>
            </div>
          </div>

          {/* Right Column: Architectural Highlights Box */}
          <div className="about-spec-col">
            <div className="spec-card">
              <div className="spec-card-header">
                <span className="spec-card-dot" aria-hidden="true" />
                <span className="spec-card-title">GARUD-AI SYSTEM SPECIFICATION</span>
              </div>

              <div className="spec-metrics-list">
                <div className="spec-metric-row">
                  <span className="spec-label">SYSTEM VERSION</span>
                  <span className="spec-val mono">v1.0.0-release</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">DECOMPILER ENGINE</span>
                  <span className="spec-val">JADX v1.5.3 + Androguard 4.1.4</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">VECTOR EMBEDDING</span>
                  <span className="spec-val mono">pgvector 64-D DNA / 384-D RAG</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">ATT&CK FRAMEWORK</span>
                  <span className="spec-val">MITRE ATT&CK Mobile v14.1</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">AI INVESTIGATION</span>
                  <span className="spec-val">5-Node Typed LangGraph Pipeline</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">CHAIN OF CUSTODY</span>
                  <span className="spec-val">Append-Only SHA-256 Merkle Log</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">EXPORT FORMATS</span>
                  <span className="spec-val mono">PDF · HTML · Markdown · JSON</span>
                </div>
                <div className="spec-metric-row">
                  <span className="spec-label">AUTHENTICATION</span>
                  <span className="spec-val">JWT Bearer + Role-Based Access</span>
                </div>
              </div>

              <div className="spec-disclaimer-box">
                <span className="mono">[STATUS]</span> 13 Phases Implemented (P00–P12). 6/6 Mandatory Requirements & 8/8 USPs Verified.
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};

