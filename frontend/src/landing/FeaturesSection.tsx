import React from 'react';

interface ProblemStatementCard {
  id: string;
  psCode: string;
  icon: string;
  title: string;
  description: string;
  badge: string;
  badgeType: 'verified' | 'disclosed' | 'primary';
  disclaimer?: string;
}

const PROBLEM_STATEMENTS: ProblemStatementCard[] = [
  {
    id: 'ps-1',
    psCode: 'PS-1',
    icon: '🔬',
    title: 'Static, Manifest & Resource Analysis',
    description:
      'Deep-dive into APK structure — manifest parsing, permission mapping, resource extraction, certificate verification, and component inventory using Androguard, Apktool, and JADX.',
    badge: 'JADX · ANDROGUARD · APKTOOL',
    badgeType: 'verified',
  },
  {
    id: 'ps-2',
    psCode: 'PS-2',
    icon: '⚡',
    title: 'Dynamic Behavioural Analysis',
    description:
      'Controlled runtime execution in an isolated Android sandbox to observe real-time behaviors, network traffic, file system changes, and evasion techniques.',
    badge: 'ISOLATED SANDBOX ARCHITECTURE',
    badgeType: 'disclosed',
    disclaimer: 'Disclosed: Windows host lacks KVM; safe fail-close architecture verified.',
  },
  {
    id: 'ps-3',
    psCode: 'PS-3',
    icon: '🔐',
    title: 'Permission, API & Evasion Analysis',
    description:
      'Identify dangerous permission combinations, suspicious API calls (reflection, crypto, shell exec), accessibility abuse, SMS interception, overlay attacks, and anti-analysis techniques.',
    badge: 'EVASION HEURISTICS',
    badgeType: 'verified',
  },
  {
    id: 'ps-4',
    psCode: 'PS-4',
    icon: '🌐',
    title: 'Network, Certificate & Library Analysis',
    description:
      'Analyze signing certificates, native shared libraries (.so ELF), third-party SDK composition (SBOM), and cross-reference known vulnerabilities via OSV advisories.',
    badge: 'OSV ADVISORIES · SBOM · ELF',
    badgeType: 'verified',
  },
  {
    id: 'ps-5',
    psCode: 'PS-5',
    icon: '🎯',
    title: 'Threat Intelligence & Risk Scoring',
    description:
      'Live threat feed integration (MalwareBazaar, URLhaus, AbuseIPDB), IOC cross-matching, MITRE ATT&CK Mobile mapping, and deterministic explainable 0–100 risk scoring.',
    badge: 'MITRE ATT&CK v14.1 · 0–100 SCORE',
    badgeType: 'primary',
  },
  {
    id: 'ps-6',
    psCode: 'PS-6',
    icon: '📊',
    title: 'Dashboard, Multi-APK Comparison & Dossiers',
    description:
      'Unified investigation dashboard with side-by-side specimen comparison, interactive threat graphs, command palette navigation, and publication-grade forensic PDF/HTML/MD/JSON export.',
    badge: 'PDF · HTML · MD · JSON EXPORT',
    badgeType: 'verified',
  },
];

export const FeaturesSection: React.FC = () => {
  return (
    <section id="features" className="landing-section features-section" aria-labelledby="features-heading">
      <div className="section-container">
        <div className="section-header">
          <div className="section-eyebrow">MANDATORY CAPABILITIES</div>
          <h2 id="features-heading" className="section-title">
            Enterprise Forensic Capabilities
          </h2>
          <p className="section-description">
            GARUD-AI addresses the complete spectrum of mobile threat analysis requirements — 
            from static reverse engineering and behavioral heuristics to verified threat intelligence and legal dossiers.
          </p>
        </div>

        <div className="features-grid">
          {PROBLEM_STATEMENTS.map((card) => (
            <article key={card.id} className="feature-card">
              <div className="card-top-strip">
                <span className="card-icon" aria-hidden="true">{card.icon}</span>
                <span className="ps-code-badge">{card.psCode}</span>
              </div>

              <h3 className="card-heading">{card.title}</h3>
              <p className="card-body-text">{card.description}</p>

              {card.disclaimer && (
                <div className="card-disclaimer" role="note">
                  <span className="disclaimer-bullet">ℹ</span> {card.disclaimer}
                </div>
              )}

              <div className="card-footer-strip">
                <span className={`tech-pill pill-${card.badgeType}`}>
                  {card.badge}
                </span>
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
};

