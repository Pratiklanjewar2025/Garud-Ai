import React from 'react';

interface PipelineStep {
  step: string;
  number: number;
  title: string;
  shortDesc: string;
  detail: string;
  icon: string;
  badge: string;
}

const PIPELINE_STEPS: PipelineStep[] = [
  {
    step: 'STEP 01',
    number: 1,
    title: 'Secure Intake & Hashing',
    shortDesc: 'Specimen Intake & Quarantine',
    detail: 'Authenticated investigator uploads specimen APK; cryptographic SHA-256 quarantine hashing, package metadata extraction, and case ID generation.',
    icon: '📥',
    badge: 'SHA-256 QUARANTINE',
  },
  {
    step: 'STEP 02',
    number: 2,
    title: 'Dynamic Sandbox & Static Extraction',
    shortDesc: 'Runtime Telemetry & DEX Lineage',
    detail: 'Autonomous dynamic analysis agent captures runtime network PCAP, API reflections, and logcat telemetry in an isolated sandbox, followed by parallel static decompilation via JADX & Androguard.',
    icon: '⚡',
    badge: 'DYNAMIC SANDBOX · JADX',
  },
  {
    step: 'STEP 03',
    number: 3,
    title: 'Threat Intel & ATT&CK Mapping',
    shortDesc: 'Feed Cross-Match & TTP Matrix',
    detail: 'Automated cross-referencing against live feeds (MalwareBazaar, URLhaus, AbuseIPDB, OSV), mapping behaviors to MITRE ATT&CK Mobile v14.1 tactics and techniques.',
    icon: '🌐',
    badge: 'MITRE ATT&CK v14.1',
  },
  {
    step: 'STEP 04',
    number: 4,
    title: 'AI Multi-Agent & DNA Scoring',
    shortDesc: 'Agentic Reasoning & Fingerprint',
    detail: '5-node LangGraph agentic reasoning with pgvector 64-D behavioral DNA fingerprint matching, threat memory retrieval, and deterministic 0–100 risk scoring.',
    icon: '🤖',
    badge: 'LANGGRAPH · PGVECTOR',
  },
  {
    step: 'STEP 05',
    number: 5,
    title: 'Court-Admissible Dossier Export',
    shortDesc: 'Tamper-Evident Report Generation',
    detail: 'Production of publication-grade forensic dossiers with cryptographic SHA-256 chain of custody in PDF, HTML, Markdown, and JSON formats for law enforcement.',
    icon: '📑',
    badge: 'MERKLE PROOF · PDF/HTML/JSON',
  },
];

export const HowItWorksSection: React.FC = () => {
  return (
    <section id="how-it-works" className="landing-section howitworks-section" aria-labelledby="howitworks-heading">
      <div className="section-container">
        <div className="section-header">
          <div className="section-eyebrow">INVESTIGATION PIPELINE</div>
          <h2 id="howitworks-heading" className="section-title">
            How GARUD-AI Works
          </h2>
          <p className="section-description">
            From specimen intake to courtroom-grade forensic attestation — five deterministic, 
            auditable stages designed for zero-hallucination malware analysis.
          </p>
        </div>

        <div className="pipeline-container">
          <div className="pipeline-track" aria-hidden="true" />

          <div className="pipeline-grid">
            {PIPELINE_STEPS.map((step) => (
              <div key={step.number} className="pipeline-step-card">
                <div className="step-badge-row">
                  <div className="step-circle" aria-label={`Step ${step.number}`}>
                    <span className="step-num">{step.number}</span>
                  </div>
                  <span className="step-tag">{step.step}</span>
                </div>

                <div className="step-icon-wrap" aria-hidden="true">
                  <span className="step-icon">{step.icon}</span>
                </div>

                <h3 className="step-title">{step.title}</h3>
                <div className="step-sub">{step.shortDesc}</div>
                <p className="step-detail">{step.detail}</p>

                <div className="step-footer">
                  <span className="tech-pill pill-cyan">{step.badge}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};

