import React, { useState } from 'react';
import type {
  DNAProfileView,
  Finding,
  FindingReviewView,
  SimilarSampleItem,
  SimilarSampleView,
} from './contracts';

interface DNAPanelProps {
  dna: DNAProfileView | null;
  similar: SimilarSampleView | null;
  findings: Finding[];
  busy: boolean;
  token?: string;
  investigationId: string;
  onTriggerRefresh: () => void;
  openEvidence: (id: string) => void;
  onSelectFinding?: (findingId: string) => void;
}

export default function DNAPanel({
  dna,
  similar,
  findings,
  busy,
  token,
  investigationId,
  onTriggerRefresh,
  openEvidence,
  onSelectFinding,
}: DNAPanelProps) {
  const [subTab, setSubTab] = useState<'fingerprint' | 'similar' | 'reviews'>('fingerprint');
  const [selectedCandidate, setSelectedCandidate] = useState<SimilarSampleItem | null>(null);
  const [filterRel, setFilterRel] = useState<string>('all');

  // Review form state
  const [selectedFindingId, setSelectedFindingId] = useState<string>(findings[0]?.id || '');
  const [reviewVerdict, setReviewVerdict] = useState<'confirmed' | 'false_positive' | 'suspicious' | 'under_review'>('confirmed');
  const [reviewHypothesis, setReviewHypothesis] = useState<string>('');
  const [reviewNotes, setReviewNotes] = useState<string>('');
  const [reviewBusy, setReviewBusy] = useState<boolean>(false);
  const [reviewMessage, setReviewMessage] = useState<string>('');
  const [reviewError, setReviewError] = useState<string>('');
  const [recentReviews, setRecentReviews] = useState<FindingReviewView[]>([]);

  const candidates = similar?.similar_samples || [];
  const exactCount = candidates.filter(c => c.relationship_type === 'EXACT_MATCH').length;
  const variantCount = candidates.filter(c => c.relationship_type === 'LIKELY_VARIANT').length;

  const filteredCandidates = candidates.filter(c => {
    if (filterRel === 'all') return true;
    return c.relationship_type === filterRel;
  });

  const vector = dna?.feature_vector || [];
  const mask = dna?.availability_mask;
  const fMap = dna?.feature_map || {};

  async function submitReview(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFindingId || !reviewNotes.trim()) return;

    setReviewBusy(true);
    setReviewMessage('');
    setReviewError('');

    try {
      const res = await fetch(`/api/v1/findings/${selectedFindingId}/review`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Request-ID': crypto.randomUUID(),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          verdict: reviewVerdict,
          notes: reviewNotes.trim(),
          hypothesis: reviewHypothesis.trim() || null,
        }),
      });

      const body = await res.json();
      if (!res.ok) {
        throw new Error(body.message || `Review submission failed (${res.status})`);
      }

      setReviewMessage(`Review recorded: Finding marked as '${reviewVerdict}'.`);
      setRecentReviews(prev => [body.data, ...prev]);
      setReviewNotes('');
      setReviewHypothesis('');
    } catch (err) {
      setReviewError(err instanceof Error ? err.message : 'Review submission error');
    } finally {
      setReviewBusy(false);
    }
  }

  return (
    <div className="dna-panel">
      {/* Banner */}
      <div className="twin-banner" role="status">
        <div>
          <div className="eyebrow">GARUD-AI MALWARE DNA · THREAT MEMORY & VARIANT INDEX (pgvector)</div>
          <h2>Malware DNA & Similarity Engine</h2>
          <p>
            64-dimensional normalized vector fingerprints, explainable nearest-variant matching, exact analysis caching, and auditable analyst threat memory.
          </p>
        </div>
        <div className="twin-banner-actions">
          <button
            type="button"
            className="phase-action"
            disabled={busy}
            onClick={onTriggerRefresh}
          >
            {busy ? 'Indexing…' : 'Refresh DNA Fingerprint'}
          </button>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="twin-metrics">
        <div>
          <span>Vector Dimensions</span>
          <strong>{dna?.dimensions || 64} Dims</strong>
        </div>
        <div>
          <span>Exact Matches</span>
          <strong style={{ color: exactCount > 0 ? '#38bdf8' : undefined }}>{exactCount}</strong>
        </div>
        <div>
          <span>Likely Variants</span>
          <strong style={{ color: variantCount > 0 ? '#fb923c' : undefined }}>{variantCount}</strong>
        </div>
        <div>
          <span>Candidates Searched</span>
          <strong>{similar?.total_candidates_searched || 0}</strong>
        </div>
        <div>
          <span>DNA Profile Version</span>
          <strong className="mono">{dna?.profile_version || 'v1.0'}</strong>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="twin-subtabs">
        <button
          type="button"
          className={subTab === 'fingerprint' ? 'active' : ''}
          onClick={() => setSubTab('fingerprint')}
        >
          DNA Vector & Feature Mask
        </button>
        <button
          type="button"
          className={subTab === 'similar' ? 'active' : ''}
          onClick={() => setSubTab('similar')}
        >
          Nearest Variant Matching ({candidates.length})
        </button>
        <button
          type="button"
          className={subTab === 'reviews' ? 'active' : ''}
          onClick={() => setSubTab('reviews')}
        >
          Threat Memory & Analyst Review
        </button>
      </div>

      {/* Subtab 1: DNA Vector & Feature Breakdown */}
      {subTab === 'fingerprint' && (
        <div className="dna-fingerprint-view">
          {/* Vector Spark Grid */}
          <div className="vector-card">
            <div className="vector-card-header">
              <h3>64-Dimensional L2-Normalized DNA Vector</h3>
              <span className="mono">Profile: {dna?.profile_version || 'v1'} · Sample {dna?.sample_sha256?.slice(0, 16)}…</span>
            </div>
            <div className="vector-cells-grid">
              {vector.length === 0 ? (
                <div className="empty-cell">Vector not extracted yet.</div>
              ) : (
                vector.map((val, idx) => {
                  const intensity = Math.min(1.0, val * 3);
                  const bg = intensity > 0.01
                    ? `rgba(56, 189, 248, ${Math.max(0.2, intensity)})`
                    : '#0e1f36';
                  return (
                    <div
                      key={idx}
                      className="vector-cell"
                      style={{ background: bg }}
                      title={`Dim ${idx}: ${val.toFixed(4)}`}
                    >
                      <span className="dim-num">{idx}</span>
                      <span className="dim-val">{val > 0.001 ? val.toFixed(2) : '0'}</span>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Missing Feature Availability Mask */}
          <div className="availability-card">
            <h3>Feature Availability & Telemetry Coverage Mask</h3>
            <p className="section-desc">
              Tracks the provenance and coverage status across 9 feature categories. Missing runtime evidence is accurately reported rather than assumed benign.
            </p>
            <div className="mask-grid">
              {mask ? (
                Object.entries(mask).map(([key, active]) => (
                  <div key={key} className={`mask-item ${active ? 'active' : 'inactive'}`}>
                    <span className="mask-key">{key.replace(/_/g, ' ').toUpperCase()}</span>
                    <span className={`mask-badge ${active ? 'badge-active' : 'badge-inactive'}`}>
                      {active ? '✓ OBSERVED & EXTRACTED' : '○ UNAVAILABLE / OFFLINE'}
                    </span>
                  </div>
                ))
              ) : (
                <div className="empty-cell">Mask loading…</div>
              )}
            </div>
          </div>

          {/* Feature Map Breakdown */}
          <div className="feature-map-grid">
            <div className="feature-section-card">
              <h4>Sensitive Permissions ({fMap.sensitive_permissions?.length || 0})</h4>
              <div className="feature-tags-list">
                {fMap.sensitive_permissions?.length ? (
                  fMap.sensitive_permissions.map((p, i) => <span key={i} className="feature-tag perm">{p}</span>)
                ) : (
                  <span className="muted-text">None declared.</span>
                )}
              </div>
            </div>

            <div className="feature-section-card">
              <h4>Code & API Rules ({fMap.code_rules?.length || 0})</h4>
              <div className="feature-tags-list">
                {fMap.code_rules?.length ? (
                  fMap.code_rules.map((r, i) => <span key={i} className="feature-tag code">{r}</span>)
                ) : (
                  <span className="muted-text">No suspicious code rules matched.</span>
                )}
              </div>
            </div>

            <div className="feature-section-card">
              <h4>MITRE Mobile Techniques ({fMap.mitre_techniques?.length || 0})</h4>
              <div className="feature-tags-list">
                {fMap.mitre_techniques?.length ? (
                  fMap.mitre_techniques.map((t, i) => <span key={i} className="feature-tag mitre">{t}</span>)
                ) : (
                  <span className="muted-text">No techniques mapped.</span>
                )}
              </div>
            </div>

            <div className="feature-section-card">
              <h4>Threat Intelligence Summary</h4>
              <div className="feature-kv-list">
                <div><span>Malicious C2 Domains:</span> <strong>{fMap.ioc_summary?.malicious_domains || 0}</strong></div>
                <div><span>Malicious IPs:</span> <strong>{fMap.ioc_summary?.malicious_ips || 0}</strong></div>
                <div><span>Threat Families:</span> <strong>{fMap.ioc_summary?.threat_families?.join(', ') || 'None identified'}</strong></div>
                <div><span>Signer Subject:</span> <strong className="mono">{fMap.certificates?.[0]?.subject || 'Unsigned or missing'}</strong></div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Subtab 2: Nearest Variant Candidates */}
      {subTab === 'similar' && (
        <div className="dna-similar-view">
          {/* Controls */}
          <div className="table-controls">
            <div className="filter-chips">
              {['all', 'EXACT_MATCH', 'LIKELY_VARIANT', 'RELATED_CAPABILITY', 'DISTANT_OR_UNRELATED'].map(k => (
                <button
                  key={k}
                  type="button"
                  className={`filter-chip ${filterRel === k ? 'active' : ''}`}
                  onClick={() => setFilterRel(k)}
                >
                  {k.replace(/_/g, ' ')}
                </button>
              ))}
            </div>
            <span className="result-counter">{filteredCandidates.length} candidate(s) found</span>
          </div>

          {filteredCandidates.length === 0 ? (
            <div className="empty-card">
              No historical APK samples match the selected similarity filter. As you ingest more investigations, the threat memory corpus expands automatically.
            </div>
          ) : (
            <div className="candidates-grid">
              {filteredCandidates.map(cand => {
                const relClass =
                  cand.relationship_type === 'EXACT_MATCH'
                    ? 'rel-exact'
                    : cand.relationship_type === 'LIKELY_VARIANT'
                    ? 'rel-variant'
                    : cand.relationship_type === 'RELATED_CAPABILITY'
                    ? 'rel-related'
                    : 'rel-distant';

                return (
                  <div
                    key={cand.run_id}
                    className={`candidate-card ${selectedCandidate?.run_id === cand.run_id ? 'selected' : ''}`}
                    onClick={() => setSelectedCandidate(cand)}
                    tabIndex={0}
                    role="button"
                    onKeyDown={e => e.key === 'Enter' && setSelectedCandidate(cand)}
                  >
                    <div className="candidate-header">
                      <div>
                        <span className={`rel-badge ${relClass}`}>{cand.relationship_type.replace(/_/g, ' ')}</span>
                        <h4 className="candidate-pkg">{cand.package_name}</h4>
                        <code className="candidate-hash">SHA-256: {cand.sample_sha256.slice(0, 16)}…</code>
                      </div>
                      <div className="sim-gauge">
                        <span className="sim-num">{cand.similarity_percentage}%</span>
                        <span className="sim-label">Similarity</span>
                      </div>
                    </div>

                    {/* Contribution Bars */}
                    <div className="contributions-strip">
                      <div className="contrib-item">
                        <span>Permissions</span>
                        <div className="contrib-bar-wrap">
                          <div className="contrib-bar" style={{ width: `${Math.round(cand.feature_contributions.permissions * 100)}%` }} />
                        </div>
                        <small>{Math.round(cand.feature_contributions.permissions * 100)}%</small>
                      </div>
                      <div className="contrib-item">
                        <span>Code / API</span>
                        <div className="contrib-bar-wrap">
                          <div className="contrib-bar" style={{ width: `${Math.round(cand.feature_contributions.code_capabilities * 100)}%` }} />
                        </div>
                        <small>{Math.round(cand.feature_contributions.code_capabilities * 100)}%</small>
                      </div>
                      <div className="contrib-item">
                        <span>Signer Key</span>
                        <div className="contrib-bar-wrap">
                          <div className="contrib-bar" style={{ width: `${Math.round(cand.feature_contributions.certificate_lineage * 100)}%` }} />
                        </div>
                        <small>{Math.round(cand.feature_contributions.certificate_lineage * 100)}%</small>
                      </div>
                      <div className="contrib-item">
                        <span>Threat / MITRE</span>
                        <div className="contrib-bar-wrap">
                          <div className="contrib-bar" style={{ width: `${Math.round(cand.feature_contributions.threat_and_mitre * 100)}%` }} />
                        </div>
                        <small>{Math.round(cand.feature_contributions.threat_and_mitre * 100)}%</small>
                      </div>
                    </div>

                    <div className="shared-count-row">
                      <span>{cand.shared_features.length} shared feature(s)</span>
                      <span>{cand.differing_features.length} differing feature(s)</span>
                      {cand.threat_family && (
                        <span className="family-pill">Family: {cand.threat_family}</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Candidate Detail Modal / Drawer */}
          {selectedCandidate && (
            <div className="technique-detail-drawer">
              <div className="drawer-header">
                <div>
                  <span className="badge-tactic">{selectedCandidate.relationship_type.replace(/_/g, ' ')}</span>
                  <h3>{selectedCandidate.package_name} ({selectedCandidate.similarity_percentage}% Match)</h3>
                  <code className="mono">SHA-256: {selectedCandidate.sample_sha256}</code>
                </div>
                <button
                  type="button"
                  className="close-btn"
                  onClick={() => setSelectedCandidate(null)}
                >
                  ✕
                </button>
              </div>

              <div className="drawer-body">
                <div className="drawer-field">
                  <label>Forensic Similarity Notice</label>
                  <p className="verdict-note-box">{selectedCandidate.similarity_verdict_note}</p>
                </div>

                <div className="drawer-field">
                  <label>Historical Analyst Verdict</label>
                  <div className="historical-verdict-pill">
                    Status: <strong>{selectedCandidate.historical_verdict.toUpperCase()}</strong>
                  </div>
                </div>

                <div className="drawer-field">
                  <label>Shared Signatures & Capabilities ({selectedCandidate.shared_features.length})</label>
                  <div className="feature-tags-list">
                    {selectedCandidate.shared_features.map((feat, i) => (
                      <span key={i} className="feature-tag shared">{feat}</span>
                    ))}
                  </div>
                </div>

                <div className="drawer-field">
                  <label>Differing Signatures & Deviations ({selectedCandidate.differing_features.length})</label>
                  <div className="feature-tags-list">
                    {selectedCandidate.differing_features.map((feat, i) => (
                      <span key={i} className="feature-tag diff">{feat}</span>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Subtab 3: Threat Memory & Analyst Reviews */}
      {subTab === 'reviews' && (
        <div className="dna-reviews-view">
          {/* Review Submission Card */}
          <div className="review-card">
            <div className="review-card-header">
              <h3>Record Analyst Finding Review & Feedback</h3>
              <p>
                Analyst reviews correct verdicts and flag false positives without altering the underlying immutable forensic evidence.
              </p>
            </div>

            {reviewMessage && <div className="notice success">{reviewMessage}</div>}
            {reviewError && <div className="notice error">{reviewError}</div>}

            <form onSubmit={submitReview} className="review-form">
              <div className="form-row">
                <label>
                  Target Finding
                  <select
                    value={selectedFindingId}
                    onChange={e => setSelectedFindingId(e.target.value)}
                    required
                  >
                    {findings.map(f => (
                      <option key={f.id} value={f.id}>
                        [{f.severity.toUpperCase()}] {f.title} ({f.rule_id})
                      </option>
                    ))}
                  </select>
                </label>

                <label>
                  Analyst Verdict
                  <select
                    value={reviewVerdict}
                    onChange={e => setReviewVerdict(e.target.value as any)}
                    required
                  >
                    <option value="confirmed">Confirmed Malicious Signature</option>
                    <option value="false_positive">False Positive (Benign Intent)</option>
                    <option value="suspicious">Suspicious / Needs Dynamic Runner</option>
                    <option value="under_review">Under Active Review</option>
                  </select>
                </label>
              </div>

              <label>
                Analyst Hypothesis (Optional)
                <input
                  type="text"
                  placeholder="e.g. Third-party advertising SDK artifact or legitimate diagnostic tool"
                  value={reviewHypothesis}
                  onChange={e => setReviewHypothesis(e.target.value)}
                  maxLength={500}
                />
              </label>

              <label>
                Forensic Notes & Rationale (Required)
                <textarea
                  rows={3}
                  placeholder="Detail why this finding was verified or flagged as false positive based on decompiled bytecode or manifest analysis…"
                  value={reviewNotes}
                  onChange={e => setReviewNotes(e.target.value)}
                  required
                />
              </label>

              <button
                type="submit"
                className="phase-action"
                disabled={reviewBusy || !selectedFindingId || !reviewNotes.trim()}
              >
                {reviewBusy ? 'Saving Review…' : 'Record Review in Threat Memory'}
              </button>
            </form>
          </div>

          {/* Recent Reviews Table */}
          {recentReviews.length > 0 && (
            <div className="reviews-history-table">
              <h4>Session Recorded Reviews</h4>
              <table className="garud-table">
                <thead>
                  <tr>
                    <th>Revision</th>
                    <th>Verdict</th>
                    <th>Finding ID</th>
                    <th>Hypothesis</th>
                    <th>Notes</th>
                    <th>Recorded At</th>
                  </tr>
                </thead>
                <tbody>
                  {recentReviews.map(r => (
                    <tr key={r.id}>
                      <td><span className="count-pill">Rev {r.revision}</span></td>
                      <td>
                        <span className={`verdict-pill ${r.verdict}`}>
                          {r.verdict.toUpperCase()}
                        </span>
                      </td>
                      <td><code className="mono">{r.finding_id.slice(0, 8)}…</code></td>
                      <td>{r.hypothesis || '—'}</td>
                      <td>{r.notes}</td>
                      <td>{new Date(r.created_at).toLocaleTimeString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

