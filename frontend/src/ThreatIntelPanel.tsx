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
  const maliciousCount = iocs.filter(i => i.enrichment?.verdict === 'malicious').length;
  const suspiciousCount = iocs.filter(i => i.enrichment?.verdict === 'suspicious').length;

  // Group techniques by tactic for the matrix view
  const tacticsMap: Record<string, MITRETechniqueView[]> = {};
  techniques.forEach(t => {
    if (!tacticsMap[t.tactic]) {
      tacticsMap[t.tactic] = [];
    }
    tacticsMap[t.tactic].push(t);
  });

  // Map of mapped technique IDs for fast lookup in corpus browser
  const mappedMap = new Map<string, MITRETechniqueView>();
  techniques.forEach(t => mappedMap.set(t.technique_id, t));

  // Fetch full corpus on demand when corpus tab is opened
  useEffect(() => {
    if (subTab === 'corpus' && !corpus && !corpusLoading) {
      setCorpusLoading(true);
      fetch('/api/v1/mitre/corpus', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
        .then(res => res.json())
        .then(json => {
          if (json && json.data) {
            setCorpus(json.data);
          }
        })
        .catch(() => {})
        .finally(() => setCorpusLoading(false));
    }
  }, [subTab, corpus, corpusLoading, token]);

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

  // Filter corpus techniques
  const corpusTechniques = (corpus?.techniques || []).filter(tech => {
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
        tech.keywords.some(k => k.toLowerCase().includes(q));
      if (!match) return false;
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
            Evidence-grounded IOC extraction correlated with curated banking trojan feeds and authoritative 56-technique MITRE ATT&CK Mobile matrix.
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
        <div>
          <span>Corpus Techniques</span>
          <strong>{corpus?.total_techniques || 56}</strong>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="twin-subtabs">
        <button
          type="button"
          className={subTab === 'matrix' ? 'active' : ''}
          onClick={() => {
            setSubTab('matrix');
            setSelectedCorpusTech(null);
          }}
        >
          ATT&CK Mobile Matrix ({techniques.length})
        </button>
        <button
          type="button"
          className={subTab === 'iocs' ? 'active' : ''}
          onClick={() => {
            setSubTab('iocs');
            setSelectedCorpusTech(null);
          }}
        >
          Indicators of Compromise ({iocs.length})
        </button>
        <button
          type="button"
          className={subTab === 'corpus' ? 'active' : ''}
          onClick={() => {
            setSubTab('corpus');
            setSelectedTechnique(null);
          }}
        >
          Full ATT&CK Corpus ({corpus?.total_techniques || 56})
        </button>
        <button
          type="button"
          className={subTab === 'gaps' ? 'active' : ''}
          onClick={() => {
            setSubTab('gaps');
            setSelectedCorpusTech(null);
          }}
        >
          Coverage & Corpus Gaps
        </button>
      </div>

      {/* View 1: ATT&CK Matrix (Mapped in Current Sample) */}
      {subTab === 'matrix' && (
        <div className="attack-matrix-view">
          {Object.keys(tacticsMap).length === 0 ? (
            <div className="empty-card">
              No ATT&CK Mobile techniques mapped for this APK sample. Run Threat Enrichment or inspect the full corpus browser tab.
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
                          Evidence: {eid.slice(0, 13)}…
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

      {/* View 2: Indicators of Compromise */}
      {subTab === 'iocs' && (
        <div className="iocs-view">
          <div className="table-controls">
            <div className="filter-chips">
              {['all', 'domain', 'url', 'ip', 'hash', 'certificate', 'malicious', 'suspicious'].map(k => (
                <button
                  key={k}
                  type="button"
                  className={`filter-chip ${iocFilter === k ? 'active' : ''}`}
                  onClick={() => setIocFilter(k)}
                >
                  {k.toUpperCase()}
                </button>
              ))}
            </div>
            <input
              type="text"
              placeholder="Search canonical value or threat family…"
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

      {/* View 3: Full MITRE ATT&CK Mobile Corpus Browser */}
      {subTab === 'corpus' && (
        <div className="corpus-browser-view">
          {corpusLoading && (
            <div className="empty-card" role="status">
              Loading authoritative MITRE ATT&CK Mobile Matrix corpus…
            </div>
          )}

          {!corpusLoading && (
            <>
              {/* Corpus Header Stats */}
              <div className="corpus-stats-strip">
                <div className="corpus-stat-card">
                  <span className="stat-label">Full Mobile Matrix Corpus</span>
                  <strong className="stat-val">{corpus?.total_techniques || 56} Techniques</strong>
                  <small>Covering all 12 mobile adversary tactics</small>
                </div>
                <div className="corpus-stat-card highlight-observed">
                  <span className="stat-label">Observed In Current APK</span>
                  <strong className="stat-val" style={{ color: '#38bdf8' }}>{techniques.length} Techniques</strong>
                  <small>Grounded in verified static findings & permissions</small>
                </div>
                <div className="corpus-stat-card">
                  <span className="stat-label">Unobserved In Sample</span>
                  <strong className="stat-val" style={{ color: '#94a3b8' }}>
                    {(corpus?.total_techniques || 56) - techniques.length} Techniques
                  </strong>
                  <small>Monitored behavioral signatures not detected</small>
                </div>
              </div>

              {/* Filters Bar */}
              <div className="corpus-filter-bar">
                <input
                  type="text"
                  placeholder="Search 56 techniques by ID (e.g. T1437), name, or keyword…"
                  value={corpusSearch}
                  onChange={e => setCorpusSearch(e.target.value)}
                  className="corpus-search-input"
                />
                <select
                  value={corpusTacticFilter}
                  onChange={e => setCorpusTacticFilter(e.target.value)}
                  className="corpus-tactic-select"
                >
                  <option value="all">All Tactics (12)</option>
                  {(corpus?.tactics || []).map(tac => (
                    <option key={tac.id} value={tac.name}>
                      {tac.name} ({tac.id})
                    </option>
                  ))}
                </select>
              </div>

              {/* Corpus Techniques Grid */}
              <div className="corpus-grid">
                {corpusTechniques.length === 0 ? (
                  <div className="empty-card">
                    No MITRE techniques match filter criteria '{corpusSearch || corpusTacticFilter}'.
                  </div>
                ) : (
                  corpusTechniques.map(tech => {
                    const isMapped = mappedMap.has(tech.technique_id);
                    const mappedItem = mappedMap.get(tech.technique_id);

                    return (
                      <div
                        key={tech.technique_id}
                        className={`corpus-card ${isMapped ? 'is-mapped' : ''} ${selectedCorpusTech?.technique_id === tech.technique_id ? 'selected' : ''}`}
                        onClick={() => setSelectedCorpusTech(tech)}
                        tabIndex={0}
                        role="button"
                        onKeyDown={e => e.key === 'Enter' && setSelectedCorpusTech(tech)}
                      >
                        <div className="corpus-card-top">
                          <div className="corpus-id-tactic">
                            <code className="tech-id">{tech.technique_id}</code>
                            <span className="badge-tactic-small">{tech.tactic}</span>
                          </div>
                          {isMapped ? (
                            <span className="badge-observed">
                              ✓ MAPPED ({Math.round((mappedItem?.confidence || tech.min_confidence) * 100)}%)
                            </span>
                          ) : (
                            <span className="badge-unobserved">○ UNOBSERVED</span>
                          )}
                        </div>

                        <div className="corpus-tech-name">{tech.technique_name}</div>
                        <p className="corpus-tech-rationale">{tech.rationale_template}</p>

                        <div className="corpus-keywords-row">
                          <span className="keywords-label">Monitored triggers:</span>
                          <div className="keyword-chips">
                            {tech.keywords.slice(0, 4).map((kw, i) => (
                              <span key={i} className="keyword-chip">{kw}</span>
                            ))}
                            {tech.keywords.length > 4 && (
                              <span className="keyword-chip-more">+{tech.keywords.length - 4}</span>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Selected Corpus Technique Modal / Detail Drawer */}
              {selectedCorpusTech && (
                <div className="technique-detail-drawer">
                  <div className="drawer-header">
                    <div>
                      <span className="badge-tactic">{selectedCorpusTech.tactic} {selectedCorpusTech.tactic_id ? `(${selectedCorpusTech.tactic_id})` : ''}</span>
                      <h3>{selectedCorpusTech.technique_id} — {selectedCorpusTech.technique_name}</h3>
                    </div>
                    <button
                      type="button"
                      className="close-btn"
                      onClick={() => setSelectedCorpusTech(null)}
                    >
                      ✕
                    </button>
                  </div>
                  <div className="drawer-body">
                    <div className="drawer-field">
                      <label>Observation Status in Current Investigation</label>
                      {mappedMap.has(selectedCorpusTech.technique_id) ? (
                        <div className="sample-status-box mapped">
                          <strong>Active Threat Signature Detected</strong>
                          <p>
                            This technique was identified with {Math.round((mappedMap.get(selectedCorpusTech.technique_id)?.confidence || selectedCorpusTech.min_confidence) * 100)}% confidence
                            backed by static findings or declared capabilities in this APK sample.
                          </p>
                          {mappedMap.get(selectedCorpusTech.technique_id)?.supporting_finding_ids.map(fid => (
                            <button
                              key={fid}
                              type="button"
                              className="chip-link"
                              onClick={() => onSelectFinding && onSelectFinding(fid)}
                            >
                              Jump to Finding: {fid.slice(0, 13)}…
                            </button>
                          ))}
                        </div>
                      ) : (
                        <div className="sample-status-box unobserved">
                          <strong>Not Detected in This APK</strong>
                          <p>
                            No declared permissions, bytecode indicators, or UI guards in this sample matched monitored signatures for {selectedCorpusTech.technique_name}.
                          </p>
                        </div>
                      )}
                    </div>

                    <div className="drawer-field">
                      <label>Adversary Behavior & Analysis Template</label>
                      <p>{selectedCorpusTech.rationale_template}</p>
                    </div>

                    <div className="drawer-field">
                      <label>Monitored Behavioral Keywords & Rules</label>
                      <div className="keyword-chips-full">
                        {selectedCorpusTech.keywords.map((kw, i) => (
                          <span key={i} className="keyword-chip large">{kw}</span>
                        ))}
                      </div>
                    </div>

                    <div className="drawer-field">
                      <label>Baseline Attribution Confidence Floor</label>
                      <div><strong>{Math.round(selectedCorpusTech.min_confidence * 100)}%</strong></div>
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* View 4: Gaps & Scope */}
      {subTab === 'gaps' && (
        <div className="gaps-view">
          <div className="scope-card">
            <h3>Investigation Scope & Threat Intelligence Coverage</h3>
            <ul>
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
              <li>Current development mode: RUNNER_ENABLED=false (Host Windows 11 environment).</li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
