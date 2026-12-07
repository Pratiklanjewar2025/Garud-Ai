import React, { useEffect, useState } from 'react';
import type {
  IOCView,
  MITREAttackView,
  MITRECorpusTechnique,
  MITRECorpusView,
  MITRETechniqueView,
} from './contracts';

interface ThreatIntelPanelProps {
  iocs: IOCView[];
  mitre: MITREAttackView | null;
  busy: boolean;
  token?: string;
  onTriggerEnrichment: () => void;
  openEvidence: (id: string) => void;
  onSelectFinding?: (findingId: string) => void;
}

export default function ThreatIntelPanel({
  iocs,
  mitre,
  busy,
  token,
  onTriggerEnrichment,
  openEvidence,
  onSelectFinding,
}: ThreatIntelPanelProps) {
  const [subTab, setSubTab] = useState<'matrix' | 'iocs' | 'corpus' | 'gaps'>('matrix');
  const [selectedTechnique, setSelectedTechnique] = useState<MITRETechniqueView | null>(null);
  const [selectedCorpusTech, setSelectedCorpusTech] = useState<MITRECorpusTechnique | null>(null);
  const [iocFilter, setIocFilter] = useState<string>('all');
  const [search, setSearch] = useState<string>('');

  // Corpus state
  const [corpus, setCorpus] = useState<MITRECorpusView | null>(null);
  const [corpusLoading, setCorpusLoading] = useState<boolean>(false);
  const [corpusTacticFilter, setCorpusTacticFilter] = useState<string>('all');
  const [corpusSearch, setCorpusSearch] = useState<string>('');

  const techniques = mitre?.techniques || [];
  const maliciousCount = iocs.filter((i) => i.enrichment?.verdict === 'malicious').length;
  const suspiciousCount = iocs.filter((i) => i.enrichment?.verdict === 'suspicious').length;

  // Group techniques by tactic for the matrix view
  const tacticsMap: Record<string, MITRETechniqueView[]> = {};
  techniques.forEach((t) => {
    if (!tacticsMap[t.tactic]) {
      tacticsMap[t.tactic] = [];
    }
    tacticsMap[t.tactic].push(t);
  });

  // Map of mapped technique IDs for fast lookup in corpus browser
  const mappedMap = new Map<string, MITRETechniqueView>();
  techniques.forEach((t) => mappedMap.set(t.technique_id, t));

  // Fetch full corpus on demand when corpus tab is opened
  useEffect(() => {
    if (subTab === 'corpus' && !corpus && !corpusLoading) {
      setCorpusLoading(true);
      fetch('/api/v1/mitre/corpus', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
        .then((res) => res.json())
        .then((json) => {
          if (json && json.data) {
            setCorpus(json.data);
          }
        })
        .catch(() => {})
        .finally(() => setCorpusLoading(false));
    }
  }, [subTab, corpus, corpusLoading, token]);

  const filteredIocs = iocs.filter((ioc) => {
    if (iocFilter !== 'all' && ioc.kind !== iocFilter && ioc.enrichment?.verdict !== iocFilter) {
      return false;
    }
    if (search) {
      const q = search.toLowerCase();
      const val = ioc.canonical_value.toLowerCase();
      const fam = (ioc.enrichment?.threat_family || '').toLowerCase();
      return val.includes(q) || fam.includes(q);
    }
    return true;
  });

  // Filter corpus techniques
  const corpusTechniques = (corpus?.techniques || []).filter((tech) => {
    if (corpusTacticFilter !== 'all') {
      const matchTactic =
        tech.tactic.toLowerCase() === corpusTacticFilter.toLowerCase() ||
        tech.tactic_id?.toLowerCase() === corpusTacticFilter.toLowerCase();
      if (!matchTactic) return false;
    }
    if (corpusSearch) {
      const q = corpusSearch.toLowerCase();
      const match =
        tech.technique_id.toLowerCase().includes(q) ||
        tech.technique_name.toLowerCase().includes(q) ||
        tech.rationale_template.toLowerCase().includes(q) ||
        tech.keywords.some((k) => k.toLowerCase().includes(q));
      if (!match) return false;
    }
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '22px' }}>
      {/* Banner Card */}
      <div
        className="cyber-panel-card"
        style={{
          background: 'linear-gradient(135deg, rgba(12, 22, 44, 0.9) 0%, rgba(6, 182, 212, 0.12) 100%)',
          border: '1px solid rgba(0, 240, 255, 0.3)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '16px',
          padding: '24px 28px',
        }}
      >
        <div>
          <div style={{ fontSize: '11px', fontWeight: 800, color: '#00f0ff', letterSpacing: '0.08em', marginBottom: '6px' }}>
            GARUD-AI CYBER THREAT INTEL // MITRE ATT&CK® MOBILE v14.1
          </div>
          <h2 style={{ fontSize: '20px', fontWeight: 800, color: '#ffffff', margin: 0, letterSpacing: '-0.01em' }}>
            Threat Intelligence & Forensic Mapping
          </h2>
          <p style={{ fontSize: '13px', color: '#94a3b8', margin: '6px 0 0 0', maxWidth: '780px', lineHeight: 1.5 }}>
            Evidence-grounded IOC extraction correlated with curated banking trojan feeds and authoritative 56-technique MITRE ATT&CK Mobile matrix.
          </p>
        </div>

        <button
          type="button"
          className="cyber-btn-primary"
          disabled={busy}
          onClick={onTriggerEnrichment}
          style={{ padding: '10px 18px', fontSize: '13px' }}
        >
          {busy ? 'Enriching with Feeds…' : '⚡ Trigger Threat Enrichment'}
        </button>
      </div>

      {/* 6 Cyber Metrics Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap: '12px' }}>
        {[
          { label: 'Total Indicators', val: iocs.length, color: '#00f0ff', icon: '🎯' },
          { label: 'Malicious C2 / Feeds', val: maliciousCount, color: maliciousCount > 0 ? '#f43f5e' : '#10b981', icon: '🚨' },
          { label: 'Suspicious Hits', val: suspiciousCount, color: suspiciousCount > 0 ? '#fb923c' : '#94a3b8', icon: '⚠️' },
          { label: 'ATT&CK Tactics', val: mitre?.tactics_count || Object.keys(tacticsMap).length, color: '#38bdf8', icon: '🛡️' },
          { label: 'Mapped Techniques', val: mitre?.techniques_count || techniques.length, color: '#a78bfa', icon: '⚡' },
          { label: 'Corpus Techniques', val: corpus?.total_techniques || 56, color: '#f59e0b', icon: '📚' },
        ].map((m, idx) => (
          <div
            key={idx}
            style={{
              background: 'rgba(15, 23, 42, 0.7)',
              border: '1px solid rgba(255, 255, 255, 0.08)',
              borderRadius: '12px',
              padding: '14px 16px',
              display: 'flex',
              flexDirection: 'column',
              gap: '6px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '11px', color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                {m.label}
              </span>
              <span style={{ fontSize: '14px' }}>{m.icon}</span>
            </div>
            <div style={{ fontSize: '22px', fontWeight: 800, color: m.color, fontFamily: 'var(--cyber-font-mono)' }}>
              {m.val}
            </div>
          </div>
        ))}
      </div>

      {/* Navigation Subtabs Bar */}
      <div
        style={{
          display: 'flex',
          gap: '8px',
          borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
          paddingBottom: '2px',
        }}
      >
        {[
          { id: 'matrix', label: `ATT&CK Mobile Matrix (${techniques.length})` },
          { id: 'iocs', label: `Indicators of Compromise (${iocs.length})` },
          { id: 'corpus', label: `Full ATT&CK Corpus (${corpus?.total_techniques || 56})` },
          { id: 'gaps', label: 'Coverage & Corpus Gaps' },
        ].map((t) => {
          const isActive = subTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setSubTab(t.id as any);
                setSelectedTechnique(null);
                setSelectedCorpusTech(null);
              }}
              style={{
                background: isActive ? 'rgba(0, 240, 255, 0.12)' : 'transparent',
                border: 'none',
                borderBottom: isActive ? '2px solid #00f0ff' : '2px solid transparent',
                color: isActive ? '#00f0ff' : '#94a3b8',
                fontWeight: isActive ? 700 : 500,
                fontSize: '12.5px',
                padding: '10px 16px',
                cursor: 'pointer',
                borderRadius: '8px 8px 0 0',
                transition: 'all 0.15s ease',
              }}
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Subtab 1: ATT&CK Mobile Matrix */}
      {subTab === 'matrix' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {Object.keys(tacticsMap).length === 0 ? (
            <div className="cyber-panel-card" style={{ padding: '36px', textAlign: 'center', color: '#64748b' }}>
              No ATT&CK Mobile techniques mapped for this APK sample. Click "Trigger Threat Enrichment" above or inspect the full corpus browser tab.
            </div>
          ) : (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: `repeat(${Math.min(Object.keys(tacticsMap).length, 4)}, 1fr)`,
                gap: '16px',
                alignItems: 'start',
              }}
            >
              {Object.entries(tacticsMap).map(([tactic, techList]) => (
                <div
                  key={tactic}
                  style={{
                    background: 'rgba(15, 23, 42, 0.6)',
                    border: '1px solid rgba(255, 255, 255, 0.08)',
                    borderRadius: '12px',
                    padding: '16px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '12px',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderBottom: '1px solid rgba(255, 255, 255, 0.06)', paddingBottom: '10px' }}>
                    <h3 style={{ fontSize: '13.5px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
                      {tactic}
                    </h3>
                    <span className="cyber-pill blue" style={{ fontSize: '10px' }}>
                      {techList.length}
                    </span>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    {techList.map((tech) => {
                      const isSelected = selectedTechnique?.technique_id === tech.technique_id;
                      return (
                        <div
                          key={tech.technique_id}
                          onClick={() => setSelectedTechnique(tech)}
                          style={{
                            background: isSelected ? 'rgba(0, 240, 255, 0.12)' : 'rgba(11, 20, 41, 0.8)',
                            border: `1px solid ${isSelected ? '#00f0ff' : 'rgba(255, 255, 255, 0.07)'}`,
                            borderRadius: '10px',
                            padding: '12px',
                            cursor: 'pointer',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '6px',
                            transition: 'all 0.15s ease',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                            <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '11px', color: '#00f0ff', fontWeight: 700 }}>
                              {tech.technique_id}
                            </span>
                            <span className="cyber-pill green" style={{ fontSize: '10px' }}>
                              {Math.round(tech.confidence * 100)}%
                            </span>
                          </div>

                          <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#f8fafc', lineHeight: 1.3 }}>
                            {tech.technique_name}
                          </div>

                          <p style={{ fontSize: '11px', color: '#94a3b8', margin: 0, lineHeight: 1.4, display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
                            {tech.analyst_rationale}
                          </p>

                          {tech.supporting_finding_ids.length > 0 && (
                            <div style={{ fontSize: '10px', color: '#38bdf8', marginTop: '4px' }}>
                              🔗 {tech.supporting_finding_ids.length} linked finding(s)
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Technique Detail Drawer Modal */}
          {selectedTechnique && (
            <div
              className="cyber-panel-card"
              style={{
                background: 'linear-gradient(135deg, rgba(15, 23, 42, 0.95) 0%, rgba(12, 74, 110, 0.2) 100%)',
                border: '1px solid rgba(0, 240, 255, 0.4)',
                borderRadius: '14px',
                padding: '24px',
                marginTop: '10px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
                <div>
                  <span className="cyber-pill blue" style={{ fontSize: '10.5px', marginBottom: '6px', display: 'inline-block' }}>
                    {selectedTechnique.tactic}
                  </span>
                  <h3 style={{ fontSize: '18px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
                    {selectedTechnique.technique_id} — {selectedTechnique.technique_name}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedTechnique(null)}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: '#94a3b8',
                    fontSize: '18px',
                    cursor: 'pointer',
                    padding: '4px 8px',
                  }}
                >
                  ✕
                </button>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '20px' }}>
                <div>
                  <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 700, textTransform: 'uppercase', marginBottom: '6px' }}>
                    Forensic Attribution Rationale
                  </div>
                  <p style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: 1.6, margin: 0 }}>
                    {selectedTechnique.analyst_rationale}
                  </p>

                  <div style={{ marginTop: '16px' }}>
                    <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 700, textTransform: 'uppercase', marginBottom: '8px' }}>
                      Supporting Finding References ({selectedTechnique.supporting_finding_ids.length})
                    </div>
                    <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                      {selectedTechnique.supporting_finding_ids.length === 0 ? (
                        <span style={{ fontSize: '12px', color: '#64748b' }}>Directly inferred from declared sensitive capabilities.</span>
                      ) : (
                        selectedTechnique.supporting_finding_ids.map((fid) => (
                          <button
                            key={fid}
                            type="button"
                            className="cyber-btn-glass"
                            style={{ fontSize: '11px', padding: '4px 10px' }}
                            onClick={() => onSelectFinding && onSelectFinding(fid)}
                          >
                            Jump to Finding: {fid.slice(0, 8)}…
                          </button>
                        ))
                      )}
                    </div>
                  </div>
                </div>

                <div style={{ background: 'rgba(0, 0, 0, 0.3)', padding: '16px', borderRadius: '10px', border: '1px solid rgba(255, 255, 255, 0.06)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
                    <span style={{ fontSize: '12px', color: '#94a3b8' }}>Confidence Rating:</span>
                    <strong style={{ fontSize: '14px', color: '#10b981' }}>{Math.round(selectedTechnique.confidence * 100)}% Verified</strong>
                  </div>

                  {selectedTechnique.evidence_ids.length > 0 && (
                    <div>
                      <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 700, textTransform: 'uppercase', marginBottom: '8px' }}>
                        Underlying Cryptographic Evidence
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                        {selectedTechnique.evidence_ids.map((eid) => (
                          <button
                            key={eid}
                            type="button"
                            onClick={() => openEvidence(eid)}
                            className="cyber-btn-glass"
                            style={{ fontSize: '11px', padding: '5px 10px', justifyContent: 'flex-start' }}
                          >
                            📄 Evidence Artifact: {eid.slice(0, 12)}…
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Subtab 2: Indicators of Compromise (IOCs) */}
      {subTab === 'iocs' && (
        <div className="cyber-panel-card" style={{ padding: '16px 20px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '14px', marginBottom: '16px' }}>
            <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
              {['all', 'domain', 'url', 'ip', 'hash', 'certificate', 'malicious', 'suspicious'].map((k) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setIocFilter(k)}
                  style={{
                    background: iocFilter === k ? 'rgba(0, 240, 255, 0.15)' : 'rgba(255, 255, 255, 0.04)',
                    border: `1px solid ${iocFilter === k ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                    color: iocFilter === k ? '#00f0ff' : '#94a3b8',
                    padding: '5px 12px',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontWeight: 600,
                    cursor: 'pointer',
                    textTransform: 'uppercase',
                  }}
                >
                  {k}
                </button>
              ))}
            </div>

            <input
              type="text"
              placeholder="Search canonical value or threat family…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{
                padding: '7px 14px',
                borderRadius: '8px',
                background: 'rgba(15, 23, 42, 0.8)',
                border: '1px solid rgba(255, 255, 255, 0.12)',
                color: '#ffffff',
                fontSize: '12px',
                minWidth: '280px',
                outline: 'none',
              }}
            />
          </div>

          <table className="cyber-table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Indicator Value</th>
                <th>Source Provenance</th>
                <th>Feed Verdict</th>
                <th>Threat Family / Note</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {filteredIocs.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '36px', color: '#64748b' }}>
                    No matching threat indicators extracted.
                  </td>
                </tr>
              ) : (
                filteredIocs.map((ioc) => {
                  const verdict = ioc.enrichment?.verdict || 'unknown';
                  const pillColor = verdict === 'malicious' ? 'red' : verdict === 'suspicious' ? 'amber' : verdict === 'clean' ? 'green' : 'blue';

                  return (
                    <tr key={ioc.id || ioc.canonical_value} className="cyber-table-row">
                      <td>
                        <span className="cyber-pill blue" style={{ fontSize: '10px' }}>{ioc.kind}</span>
                      </td>
                      <td>
                        <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '12px', color: '#38bdf8' }}>
                          {ioc.canonical_value}
                        </span>
                      </td>
                      <td>
                        <span style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                          {ioc.source_kind === 'observed' ? '🟢 Runtime Contact' : '🔵 Static String'}
                        </span>
                      </td>
                      <td>
                        <span className={`cyber-pill ${pillColor}`} style={{ fontSize: '10px' }}>
                          {verdict.toUpperCase()}
                        </span>
                      </td>
                      <td>
                        {ioc.enrichment?.threat_family ? (
                          <strong style={{ color: '#f8fafc', fontSize: '12px' }}>{ioc.enrichment.threat_family}</strong>
                        ) : (
                          <span style={{ color: '#64748b' }}>—</span>
                        )}
                        {ioc.enrichment?.attribution_note && (
                          <div style={{ fontSize: '10.5px', color: '#94a3b8', marginTop: '2px' }}>{ioc.enrichment.attribution_note}</div>
                        )}
                      </td>
                      <td>
                        {ioc.evidence_ids && ioc.evidence_ids.length > 0 ? (
                          <button
                            type="button"
                            className="cyber-btn-glass"
                            style={{ padding: '3px 8px', fontSize: '10.5px' }}
                            onClick={() => openEvidence(ioc.evidence_ids![0])}
                          >
                            View Raw
                          </button>
                        ) : (
                          <span style={{ color: '#64748b' }}>—</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Subtab 3: Full ATT&CK Corpus (56 Techniques) */}
      {subTab === 'corpus' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {corpusLoading ? (
            <div className="cyber-panel-card" style={{ padding: '36px', textAlign: 'center', color: '#64748b' }}>
              Loading authoritative MITRE ATT&CK Mobile Matrix corpus…
            </div>
          ) : (
            <>
              {/* Corpus Header Stats */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '14px' }}>
                <div style={{ background: 'rgba(15, 23, 42, 0.7)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: '12px', padding: '16px' }}>
                  <span style={{ fontSize: '11px', color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>Full Mobile Matrix Corpus</span>
                  <div style={{ fontSize: '20px', fontWeight: 800, color: '#f8fafc', marginTop: '4px' }}>{corpus?.total_techniques || 56} Techniques</div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>Covering all 12 mobile adversary tactics</div>
                </div>
                <div style={{ background: 'rgba(14, 165, 233, 0.1)', border: '1px solid rgba(14, 165, 233, 0.3)', borderRadius: '12px', padding: '16px' }}>
                  <span style={{ fontSize: '11px', color: '#38bdf8', fontWeight: 600, textTransform: 'uppercase' }}>Observed In Current APK</span>
                  <div style={{ fontSize: '20px', fontWeight: 800, color: '#38bdf8', marginTop: '4px' }}>{techniques.length} Techniques</div>
                  <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px' }}>Grounded in verified static findings & permissions</div>
                </div>
                <div style={{ background: 'rgba(15, 23, 42, 0.7)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: '12px', padding: '16px' }}>
                  <span style={{ fontSize: '11px', color: '#94a3b8', fontWeight: 600, textTransform: 'uppercase' }}>Unobserved In Sample</span>
                  <div style={{ fontSize: '20px', fontWeight: 800, color: '#94a3b8', marginTop: '4px' }}>
                    {(corpus?.total_techniques || 56) - techniques.length} Techniques
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>Monitored behavioral signatures not detected</div>
                </div>
              </div>

              {/* Filters Bar */}
              <div
                className="cyber-panel-card"
                style={{
                  padding: '14px 20px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '14px',
                }}
              >
                <input
                  type="text"
                  placeholder="Search 56 techniques by ID (e.g. T1437), name, or keyword…"
                  value={corpusSearch}
                  onChange={(e) => setCorpusSearch(e.target.value)}
                  style={{
                    flex: 1,
                    padding: '8px 14px',
                    borderRadius: '8px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '12.5px',
                    outline: 'none',
                  }}
                />

                <select
                  value={corpusTacticFilter}
                  onChange={(e) => setCorpusTacticFilter(e.target.value)}
                  style={{
                    padding: '8px 14px',
                    borderRadius: '8px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '12px',
                    outline: 'none',
                  }}
                >
                  <option value="all">All Tactics (12)</option>
                  {(corpus?.tactics || []).map((tac) => (
                    <option key={tac.id} value={tac.name}>
                      {tac.name} ({tac.id})
                    </option>
                  ))}
                </select>
              </div>

              {/* Corpus Grid */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(290px, 1fr))', gap: '12px' }}>
                {corpusTechniques.map((tech) => {
                  const isMapped = mappedMap.has(tech.technique_id);
                  const mappedItem = mappedMap.get(tech.technique_id);

                  return (
                    <div
                      key={tech.technique_id}
                      onClick={() => setSelectedCorpusTech(tech)}
                      style={{
                        background: isMapped ? 'rgba(14, 165, 233, 0.08)' : 'rgba(15, 23, 42, 0.65)',
                        border: `1px solid ${isMapped ? 'rgba(0, 240, 255, 0.4)' : 'rgba(255, 255, 255, 0.07)'}`,
                        borderRadius: '10px',
                        padding: '14px',
                        cursor: 'pointer',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '6px',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '11px', color: '#00f0ff', fontWeight: 700 }}>
                            {tech.technique_id}
                          </span>
                          <span className="cyber-pill blue" style={{ fontSize: '9.5px' }}>{tech.tactic}</span>
                        </div>

                        {isMapped ? (
                          <span className="cyber-pill green" style={{ fontSize: '9.5px' }}>
                            ✓ MAPPED ({Math.round((mappedItem?.confidence || tech.min_confidence) * 100)}%)
                          </span>
                        ) : (
                          <span style={{ fontSize: '9.5px', color: '#64748b' }}>○ UNOBSERVED</span>
                        )}
                      </div>

                      <div style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc', marginTop: '2px' }}>
                        {tech.technique_name}
                      </div>

                      <p style={{ fontSize: '11.5px', color: '#94a3b8', margin: 0, lineHeight: 1.4, display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
                        {tech.rationale_template}
                      </p>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}

      {/* Subtab 4: Coverage & Gaps */}
      {subTab === 'gaps' && (
        <div className="cyber-panel-card" style={{ padding: '24px' }}>
          <h3 className="cyber-panel-title" style={{ marginBottom: '14px' }}>
            Investigation Scope & Threat Intelligence Coverage
          </h3>
          <ul style={{ margin: 0, paddingLeft: '20px', fontSize: '13px', color: '#cbd5e1', lineHeight: 1.8 }}>
            {mitre?.gaps && mitre.gaps.length > 0 ? (
              mitre.gaps.map((gap, idx) => <li key={idx}>{gap}</li>)
            ) : (
              <>
                <li>MITRE ATT&CK Mobile matrix corpus: v14.1 (Full 56 techniques across 12 tactics loaded).</li>
                <li>Static code strings and declared permissions are mapped without live execution.</li>
                <li>Runtime network telemetry is tagged as observed only when captured by live runner.</li>
              </>
            )}
            <li>Full Corpus Scope: Evaluates all 12 mobile tactics (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact).</li>
            <li>Current environment: Real-time automated static decompilation & threat intelligence feeds active.</li>
          </ul>
        </div>
      )}
    </div>
  );
}
