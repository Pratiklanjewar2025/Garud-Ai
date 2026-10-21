import React, { useState } from 'react';
import type { IOCView, MITREAttackView, MITRETechniqueView } from './contracts';

interface ThreatIntelPanelProps {
  iocs: IOCView[];
  mitre: MITREAttackView | null;
  busy: boolean;
  onTriggerEnrichment: () => void;
  openEvidence: (id: string) => void;
  onSelectFinding?: (findingId: string) => void;
}

export default function ThreatIntelPanel({
  iocs,
  mitre,
  busy,
  onTriggerEnrichment,
  openEvidence,
  onSelectFinding,
}: ThreatIntelPanelProps) {
  const [subTab, setSubTab] = useState<'matrix' | 'iocs' | 'gaps'>('matrix');
  const [selectedTechnique, setSelectedTechnique] = useState<MITRETechniqueView | null>(null);
  const [iocFilter, setIocFilter] = useState<string>('all');
  const [search, setSearch] = useState<string>('');

  const techniques = mitre?.techniques || [];
  const maliciousCount = iocs.filter(i => i.enrichment?.verdict === 'malicious').length;
  const suspiciousCount = iocs.filter(i => i.enrichment?.verdict === 'suspicious').length;

  // Group techniques by tactic
  const tacticsMap: Record<string, MITRETechniqueView[]> = {};
  techniques.forEach(t => {
    if (!tacticsMap[t.tactic]) {
      tacticsMap[t.tactic] = [];
    }
    tacticsMap[t.tactic].push(t);
  });

  const filteredIocs = iocs.filter(ioc => {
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

  return (
    <div className="threat-intel-panel">
      {/* Banner */}
      <div className="twin-banner" role="status">
        <div>
          <div className="eyebrow">GARUD-AI CYBER THREAT INTEL · MITRE ATT&CK® MOBILE v14.1</div>
          <h2>Threat Intelligence & Forensic Mapping</h2>
          <p>
            Evidence-grounded IOC extraction correlated with curated banking trojan feeds and MITRE ATT&CK Mobile adversary matrix.
          </p>
        </div>
        <div className="twin-banner-actions">
          <button
            type="button"
            className="phase-action"
            disabled={busy}
            onClick={onTriggerEnrichment}
          >
            {busy ? 'Enriching…' : 'Trigger Threat Enrichment'}
          </button>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="twin-metrics">
        <div>
          <span>Total Indicators</span>
          <strong>{iocs.length}</strong>
        </div>
        <div>
          <span>Malicious C2 / Feeds</span>
          <strong style={{ color: maliciousCount > 0 ? '#f43f5e' : undefined }}>{maliciousCount}</strong>
        </div>
        <div>
          <span>Suspicious Hits</span>
          <strong style={{ color: suspiciousCount > 0 ? '#fb923c' : undefined }}>{suspiciousCount}</strong>
        </div>
        <div>
          <span>ATT&CK Tactics</span>
          <strong>{mitre?.tactics_count || Object.keys(tacticsMap).length}</strong>
        </div>
        <div>
          <span>Mapped Techniques</span>
          <strong>{mitre?.techniques_count || techniques.length}</strong>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="twin-subtabs">
        <button
          type="button"
          className={subTab === 'matrix' ? 'active' : ''}
          onClick={() => setSubTab('matrix')}
        >
          ATT&CK Mobile Matrix ({techniques.length})
        </button>
        <button
          type="button"
          className={subTab === 'iocs' ? 'active' : ''}
          onClick={() => setSubTab('iocs')}
        >
          Indicators of Compromise ({iocs.length})
        </button>
        <button
          type="button"
          className={subTab === 'gaps' ? 'active' : ''}
          onClick={() => setSubTab('gaps')}
        >
          Coverage & Corpus Gaps
        </button>
      </div>

      {/* View: ATT&CK Matrix */}
      {subTab === 'matrix' && (
        <div className="attack-matrix-view">
          {Object.keys(tacticsMap).length === 0 ? (
            <div className="empty-card">
              No ATT&CK Mobile techniques mapped yet. Run Threat Enrichment or static rule analysis.
            </div>
          ) : (
            <div className="attack-tactics-grid">
              {Object.entries(tacticsMap).map(([tactic, techList]) => (
                <div key={tactic} className="tactic-column">
                  <div className="tactic-header">
                    <h4>{tactic}</h4>
                    <span className="count-pill">{techList.length}</span>
                  </div>
                  <div className="tactic-cards">
                    {techList.map(tech => (
                      <div
                        key={tech.technique_id}
                        className={`technique-card ${selectedTechnique?.technique_id === tech.technique_id ? 'selected' : ''}`}
                        onClick={() => setSelectedTechnique(tech)}
                        tabIndex={0}
                        role="button"
                        onKeyDown={e => e.key === 'Enter' && setSelectedTechnique(tech)}
                      >
                        <div className="tech-badge-row">
                          <code className="tech-id">{tech.technique_id}</code>
                          <span className="confidence-pill">{Math.round(tech.confidence * 100)}%</span>
                        </div>
                        <div className="tech-title">{tech.technique_name}</div>
                        <p className="tech-rationale">{tech.analyst_rationale}</p>
                        {tech.supporting_finding_ids.length > 0 && (
                          <div className="tech-findings-count">
                            {tech.supporting_finding_ids.length} linked finding(s)
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Technique Detail Drawer Modal */}
          {selectedTechnique && (
            <div className="technique-detail-drawer">
              <div className="drawer-header">
                <div>
                  <span className="badge-tactic">{selectedTechnique.tactic}</span>
                  <h3>{selectedTechnique.technique_id} — {selectedTechnique.technique_name}</h3>
                </div>
                <button
                  type="button"
                  className="close-btn"
                  onClick={() => setSelectedTechnique(null)}
                >
                  ✕
                </button>
              </div>
              <div className="drawer-body">
                <div className="drawer-field">
                  <label>Forensic Rationale</label>
                  <p>{selectedTechnique.analyst_rationale}</p>
                </div>
                <div className="drawer-field">
                  <label>Attribution Confidence</label>
                  <div><strong>{Math.round(selectedTechnique.confidence * 100)}%</strong></div>
                </div>
                <div className="drawer-field">
                  <label>Supporting Finding IDs ({selectedTechnique.supporting_finding_ids.length})</label>
                  <div className="supporting-ids-list">
                    {selectedTechnique.supporting_finding_ids.length === 0 ? (
                      <span className="muted-text">Directly inferred from declared sensitive permissions.</span>
                    ) : (
                      selectedTechnique.supporting_finding_ids.map(fid => (
                        <button
                          key={fid}
                          type="button"
                          className="chip-link"
                          onClick={() => onSelectFinding && onSelectFinding(fid)}
                        >
                          Finding: {fid.slice(0, 13)}…
                        </button>
                      ))
                    )}
                  </div>
                </div>
                {selectedTechnique.evidence_ids.length > 0 && (
                  <div className="drawer-field">
                    <label>Underlying Raw Evidence</label>
                    <div className="supporting-ids-list">
                      {selectedTechnique.evidence_ids.map(eid => (
                        <button
                          key={eid}
                          type="button"
                          className="chip-link evidence-chip"
                          onClick={() => openEvidence(eid)}
                        >
                          Evidence {eid.slice(0, 8)}…
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* View: IOCs Table */}
      {subTab === 'iocs' && (
        <div className="iocs-view">
          <div className="iocs-controls">
            <div className="filter-group">
              <button
                type="button"
                className={iocFilter === 'all' ? 'active' : ''}
                onClick={() => setIocFilter('all')}
              >
                All ({iocs.length})
              </button>
              <button
                type="button"
                className={iocFilter === 'malicious' ? 'active' : ''}
                onClick={() => setIocFilter('malicious')}
              >
                Malicious ({maliciousCount})
              </button>
              <button
                type="button"
                className={iocFilter === 'domain' ? 'active' : ''}
                onClick={() => setIocFilter('domain')}
              >
                Domains
              </button>
              <button
                type="button"
                className={iocFilter === 'ip' ? 'active' : ''}
                onClick={() => setIocFilter('ip')}
              >
                IPs
              </button>
              <button
                type="button"
                className={iocFilter === 'hash' ? 'active' : ''}
                onClick={() => setIocFilter('hash')}
              >
                Hashes / Certs
              </button>
            </div>
            <input
              type="text"
              placeholder="Search indicators or threat families…"
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="search-input"
            />
          </div>

          <table className="garud-table">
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
                  <td colSpan={6} className="empty-cell">
                    No matching indicators found.
                  </td>
                </tr>
              ) : (
                filteredIocs.map(ioc => {
                  const verdict = ioc.enrichment?.verdict || 'unknown';
                  const verdictClass =
                    verdict === 'malicious'
                      ? 'badge-malicious'
                      : verdict === 'suspicious'
                      ? 'badge-suspicious'
                      : verdict === 'clean'
                      ? 'badge-clean'
                      : 'badge-unknown';

                  return (
                    <tr key={ioc.id || ioc.canonical_value}>
                      <td>
                        <span className="badge-kind">{ioc.kind}</span>
                      </td>
                      <td>
                        <code className="ioc-value">{ioc.canonical_value}</code>
                      </td>
                      <td>
                        <span className={`source-badge ${ioc.source_kind}`}>
                          {ioc.source_kind === 'observed' ? 'Runtime Contact' : 'Static String'}
                        </span>
                      </td>
                      <td>
                        <span className={verdictClass}>{verdict.toUpperCase()}</span>
                      </td>
                      <td>
                        {ioc.enrichment?.threat_family ? (
                          <strong>{ioc.enrichment.threat_family}</strong>
                        ) : (
                          <span className="muted-text">—</span>
                        )}
                        {ioc.enrichment?.attribution_note && (
                          <div className="ioc-note">{ioc.enrichment.attribution_note}</div>
                        )}
                      </td>
                      <td>
                        {ioc.evidence_ids && ioc.evidence_ids.length > 0 ? (
                          <button
                            type="button"
                            className="chip-link"
                            onClick={() => openEvidence(ioc.evidence_ids![0])}
                          >
                            View Raw
                          </button>
                        ) : (
                          <span className="muted-text">—</span>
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

      {/* View: Gaps & Scope */}
      {subTab === 'gaps' && (
        <div className="gaps-view">
          <div className="scope-card">
            <h3>Investigation Scope & Threat Intelligence Limitations</h3>
            <ul>
              {mitre?.gaps && mitre.gaps.length > 0 ? (
                mitre.gaps.map((gap, idx) => <li key={idx}>{gap}</li>)
              ) : (
                <>
                  <li>MITRE ATT&CK Mobile corpus: v14.1.</li>
                  <li>Static code strings and declared permissions are mapped without live execution.</li>
                  <li>Runtime network telemetry is tagged as observed only when captured by live runner.</li>
                </>
              )}
              <li>Current development mode: RUNNER_ENABLED=false (Host Windows 11).</li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
