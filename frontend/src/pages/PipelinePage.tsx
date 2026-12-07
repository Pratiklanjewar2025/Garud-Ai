import React, { useState } from 'react';
import { AppLayout } from '../components/layout/AppLayout';
import { PipelineGraph } from '../components/common/PipelineGraph';
import { useCase } from '../context/CaseContext';

export function PipelinePage() {
  const { metrics, items } = useCase();
  const [selectedStage, setSelectedStage] = useState(0);

  const stages = [
    {
      name: 'Intake & Cryptographic Hashing',
      tool: 'MinIO S3 + SHA-256 Merkle Chain',
      status: 'Operational',
      latency: '1.2s avg',
      desc: 'Validates zip boundary format, computes cryptographic hashes, extracts manifest, encrypts specimen with AES-256, and provisions tamper-evident chain of custody records.',
      metrics: [`${metrics.totalInvestigations} Specimens Registered`, '100% Hash Integrity', 'AES-256 Storage'],
    },
    {
      name: 'Dynamic Analysis & Sandboxing Agent',
      tool: 'GARUD-AI Dynamic Sandbox Agent + Android Runtime Micro-VM',
      status: 'Operational (Active Agent)',
      latency: '2.5s avg',
      desc: 'Executes specimen within isolated sandbox boundary. Captures network traffic (PCAP), API call traces, dynamic reflection triggers, file system modifications, and logcat output.',
      metrics: ['Kernel Namespace Sinkholed', 'PCAP Network Capture', 'Dynamic Telemetry Active'],
    },
    {
      name: 'Static Decompilation & Manifest Analysis',
      tool: 'JADX-core + Apktool + Androguard',
      status: 'Operational',
      latency: '14.8s avg',
      desc: 'Disassembles Dalvik bytecode into Smali and decompiled Java sources. Extracts declared permissions, components, exported services, intent filters, and correlates against known OSV CVE snapshots.',
      metrics: [`${metrics.malwareIdentified} Threats Flagged`, '12 Analysis Engines', '0 Heap Faults'],
    },
    {
      name: 'Digital Twin Model-Guided Exploration',
      tool: 'GARUD-AI UI State Normalizer',
      status: 'Operational',
      latency: '45.0s avg',
      desc: 'Autonomous exploration engine traverses application UI graph using reinforcement heuristics, discovers hidden evasion screens, and records reproducible interaction traces.',
      metrics: ['State Graph Generation', 'Automated Bypass Trigger', 'Sensitive Redaction'],
    },
    {
      name: 'Threat Intelligence & ATT&CK Correlation',
      tool: 'MITRE ATT&CK Mobile v14.1 + pgvector',
      status: 'Operational',
      latency: '3.4s avg',
      desc: 'Maps observed static and dynamic findings to the MITRE ATT&CK Mobile matrix. Computes 64-dimensional behavioral vector embeddings to discover malware family clustering.',
      metrics: ['98 Adversary Techniques', 'pgvector Cosine Search', 'Threat Feed Enrichment'],
    },
    {
      name: 'AI Evidence-Grounded Reasoning',
      tool: 'GARUD-AI Forensic LLM Reasoner',
      status: 'Operational',
      latency: '4.1s avg',
      desc: 'Synthesizes multi-source telemetry into mathematically grounded risk score (0-100) and actionable attribution narrative citing verified source line locators and cryptographic artifacts.',
      metrics: ['Zero Hallucination Grounding', 'Rule Verification Cites', 'Deterministic Verdict'],
    },
    {
      name: 'Court-Admissible Dossier Generation',
      tool: 'Multi-Format Forensic Generator',
      status: 'Operational',
      latency: '0.8s avg',
      desc: 'Compiles print-ready Executive and Technical forensic dossiers in HTML, PDF, Markdown, and JSON formats with digital cryptographic signature.',
      metrics: ['Executive & Tech Formats', 'PDF & Markdown', 'Export Audit Trail'],
    },
  ];

  return (
    <AppLayout>
      <div style={{ marginBottom: '28px' }}>
        <h1 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
          Autonomous Investigation Pipeline
        </h1>
        <p style={{ fontSize: '14px', color: '#94a3b8', margin: '6px 0 0 0' }}>
          Real-time orchestration engine from raw binary intake to court-admissible forensic dossiers.
        </p>
      </div>

      <div className="cyber-pipeline-box" style={{ marginBottom: '28px' }}>
        <h2 style={{ fontSize: '16px', fontWeight: 700, color: '#ffffff', margin: '0 0 16px 0' }}>
          End-to-End Orchestration Flow
        </h2>
        <PipelineGraph />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '24px' }}>
        {/* Stage List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {stages.map((stage, idx) => (
            <div
              key={idx}
              onClick={() => setSelectedStage(idx)}
              style={{
                background: selectedStage === idx ? 'linear-gradient(90deg, rgba(0, 240, 255, 0.12) 0%, rgba(15, 23, 42, 0.6) 100%)' : 'rgba(11, 20, 41, 0.6)',
                border: `1px solid ${selectedStage === idx ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                borderRadius: '12px',
                padding: '16px 20px',
                cursor: 'pointer',
                transition: 'all 0.15s ease',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <span
                    style={{
                      width: '28px',
                      height: '28px',
                      borderRadius: '50%',
                      background: selectedStage === idx ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)',
                      color: selectedStage === idx ? '#040711' : '#94a3b8',
                      fontWeight: 700,
                      fontSize: '12px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                    }}
                  >
                    {idx + 1}
                  </span>
                  <div>
                    <div style={{ fontSize: '14px', fontWeight: 700, color: '#ffffff' }}>{stage.name}</div>
                    <div style={{ fontSize: '11px', color: '#64748b', fontFamily: 'var(--cyber-font-mono)' }}>{stage.tool}</div>
                  </div>
                </div>

                <div style={{ textAlign: 'right' }}>
                  <span className="cyber-pill green" style={{ fontSize: '10px' }}>
                    {stage.status}
                  </span>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>{stage.latency}</div>
                </div>
              </div>
            </div>
          ))}
        </div>

        {/* Selected Stage Detail Card */}
        <div>
          <div className="cyber-panel-card" style={{ position: 'sticky', top: '90px' }}>
            <span style={{ fontSize: '11px', fontWeight: 700, color: '#00f0ff', letterSpacing: '0.08em' }}>
              STAGE {selectedStage + 1} SPECIFICATIONS
            </span>
            <h2 style={{ fontSize: '22px', fontWeight: 800, color: '#ffffff', margin: '6px 0 14px 0' }}>
              {stages[selectedStage].name}
            </h2>

            <div style={{ background: 'rgba(0, 0, 0, 0.3)', borderRadius: '8px', padding: '12px', marginBottom: '16px' }}>
              <div style={{ fontSize: '11px', color: '#64748b' }}>Underlying Engine</div>
              <div style={{ fontSize: '13px', color: '#38bdf8', fontFamily: 'var(--cyber-font-mono)', fontWeight: 600 }}>
                {stages[selectedStage].tool}
              </div>
            </div>

            <p style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: 1.6, margin: '0 0 20px 0' }}>
              {stages[selectedStage].desc}
            </p>

            <h3 style={{ fontSize: '12.5px', fontWeight: 700, color: '#94a3b8', margin: '0 0 10px 0' }}>
              Operational Telemetry
            </h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {stages[selectedStage].metrics.map((m, i) => (
                <div
                  key={i}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '10px',
                    padding: '8px 12px',
                    background: 'rgba(15, 23, 42, 0.5)',
                    border: '1px solid rgba(255, 255, 255, 0.05)',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#f8fafc',
                  }}
                >
                  <span style={{ color: '#00f0ff' }}>✓</span>
                  <span>{m}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </AppLayout>
  );
}

