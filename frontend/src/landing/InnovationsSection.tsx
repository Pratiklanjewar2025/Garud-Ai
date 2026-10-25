import React from 'react';

interface InnovationCard {
  id: string;
  uspCode: string;
  icon: string;
  title: string;
  description: string;
  badge: string;
  phase: string;
}

const INNOVATIONS: InnovationCard[] = [
  {
    id: 'usp-1',
    uspCode: 'USP-01',
    icon: '🧬',
    title: '64-D Malware DNA Fingerprinting',
    description:
      'Transforms every APK into a 64-dimensional behavioral fingerprint vector, enabling instant cosine-similarity matching against known malware families and variant detection via pgvector.',
    badge: 'PGVECTOR COSINE SIMILARITY',
    phase: 'Phase 07',
  },
  {
    id: 'usp-2',
    uspCode: 'USP-02',
    icon: '🔮',
    title: 'APK Digital Twin Simulation Engine',
    description:
      'Constructs a deterministic UI state-machine graph with model-guided navigation, timed transitions, sensitive value redaction, and reproducible interaction trace replay — modeled exploration, not live emulation.',
    badge: 'STATE-MACHINE GRAPH',
    phase: 'Phase 05',
  },
  {
    id: 'usp-3',
    uspCode: 'USP-03',
    icon: '🧠',
    title: 'Cybersecurity RAG & Threat Memory',
    description:
      'Evidence-grounded retrieval-augmented generation using pgvector 384-D document embeddings, indexing approved threat intel, previous case verdicts, and analyst feedback with cited, verifiable answers.',
    badge: '384-D VECTOR EMBEDDINGS',
    phase: 'Phase 08',
  },
  {
    id: 'usp-4',
    uspCode: 'USP-04',
    icon: '🤖',
    title: 'Multi-Agent AI Investigation Engine',
    description:
      'A typed 5-node LangGraph-style pipeline where specialized AI agents collaboratively investigate APKs with tool-allowlisted nodes, grounded claim validation, and evidence-cited report summaries.',
    badge: '5-NODE LANGGRAPH PIPELINE',
    phase: 'Phase 08',
  },
  {
    id: 'usp-5',
    uspCode: 'USP-05',
    icon: '🕸️',
    title: 'Fraud Campaign Correlation Graph',
    description:
      'Builds an APK↔IOC↔signer bipartite graph using Jaccard IOC projection to link related specimens, uncover shared infrastructure, and trace data exfiltration chains across campaigns.',
    badge: 'JACCARD GRAPH PROJECTION',
    phase: 'Phase 09',
  },
  {
    id: 'usp-6',
    uspCode: 'USP-06',
    icon: '⛓️',
    title: 'Forensic Evidence Chain & Replay',
    description:
      'Append-only SHA-256 Merkle chain ensuring tamper-proof provenance for every evidence artifact, with cryptographic verification, replay manifests, and court-admissible integrity guarantees.',
    badge: 'SHA-256 MERKLE CUSTODY',
    phase: 'Phase 10',
  },
  {
    id: 'usp-7',
    uspCode: 'USP-07',
    icon: '🔄',
    title: 'Evasion-Aware Differential Analysis',
    description:
      'Compares static vs runtime or dual-environment execution profiles to detect evasion-triggered dormant code, behavioral disparities, and anti-analysis techniques that only activate under specific conditions.',
    badge: 'DIFFERENTIAL COMPARISON',
    phase: 'Phase 10',
  },
  {
    id: 'usp-8',
    uspCode: 'USP-08',
    icon: '📐',
    title: 'Coverage & Blind-Spot Detection',
    description:
      'Mathematically computes investigation completeness as Coverage% = Succeeded / (Attempted + Available + Unsupported), explicitly surfacing blind spots and recommending next authorized testing steps.',
    badge: 'MATHEMATICAL COVERAGE',
    phase: 'Phase 10',
  },
];

export const InnovationsSection: React.FC = () => {
  return (
    <section id="innovations" className="landing-section innovations-section" aria-labelledby="innovations-heading">
      <div className="section-container">
        <div className="section-header">
          <div className="section-eyebrow">RESEARCH & ARCHITECTURAL BREAKTHROUGHS</div>
          <h2 id="innovations-heading" className="section-title">
            8 Unique Selling Propositions (USPs)
          </h2>
          <p className="section-description">
            Engineered beyond conventional mobile sandboxes — combining high-dimensional vector memory, 
            deterministic UI graph simulation, multi-agent reasoning, and mathematical evidence custody.
          </p>
        </div>

        <div className="innovations-grid">
          {INNOVATIONS.map((item) => (
            <article key={item.id} className="innovation-card">
              <div className="card-top-strip">
                <span className="card-icon" aria-hidden="true">{item.icon}</span>
                <span className="phase-indicator">{item.phase}</span>
              </div>

              <div className="usp-code-label">{item.uspCode}</div>
              <h3 className="card-heading">{item.title}</h3>
              <p className="card-body-text">{item.description}</p>

              <div className="card-footer-strip">
                <span className="tech-pill pill-cyan">
                  {item.badge}
                </span>
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
};

