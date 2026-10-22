import React, { useState, useEffect } from 'react';
import {
  AIInvestigationView,
  InvestigationQAView,
  CampaignClusterGraph,
  apiGet,
  apiPost,
} from './contracts';

interface AIInvestigationPanelProps {
  investigationId: string;
  token: string;
}

export const AIInvestigationPanel: React.FC<AIInvestigationPanelProps> = ({
  investigationId,
  token,
}) => {
  const [data, setData] = useState<AIInvestigationView | null>(null);
  const [campaigns, setCampaigns] = useState<CampaignClusterGraph | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [activeSubTab, setActiveSubTab] = useState<'pipeline' | 'attribution' | 'qa'>('pipeline');

  // Interactive Q&A State
  const [question, setQuestion] = useState<string>('');
  const [qaHistory, setQaHistory] = useState<InvestigationQAView[]>([]);
  const [asking, setAsking] = useState<boolean>(false);
  const [qaError, setQaError] = useState<string | null>(null);

  const fetchInvestigation = async () => {
    try {
      setLoading(true);
      setError(null);
      const res = await apiGet<AIInvestigationView>(
        `/api/v1/investigations/${investigationId}/ai-investigation`,
        token
      );
      setData(res);

      // Fetch campaign cluster graph
      const camp = await apiGet<CampaignClusterGraph>(
        `/api/v1/investigations/${investigationId}/campaigns`,
        token
      );
      setCampaigns(camp);
    } catch (err: any) {
      setError(err.message || 'Failed to load AI investigation');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (investigationId && token) {
      fetchInvestigation();
    }
  }, [investigationId, token]);

  const handleAsk = async (e?: React.FormEvent, customQ?: string) => {
    if (e) e.preventDefault();
    const q = customQ || question;
    if (!q.trim()) return;

    try {
      setAsking(true);
      setQaError(null);
      const res = await apiPost<{ question: string }, InvestigationQAView>(
        `/api/v1/investigations/${investigationId}/ask`,
        token,
        { question: q }
      );
      setQaHistory((prev) => [res, ...prev]);
      if (!customQ) setQuestion('');
    } catch (err: any) {
      setQaError(err.message || 'Failed to submit inquiry');
    } finally {
      setAsking(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="twin-loading">
        <div className="spinner" />
        <p>Coordinating multi-agent cybersecurity investigation & RAG retrieval…</p>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="error-card">
        <h3>Investigation Unavailable</h3>
        <p>{error}</p>
        <button type="button" className="phase-action" onClick={fetchInvestigation}>
          Retry Analysis
        </button>
      </div>
    );
  }

  const attribution = data?.threat_attribution;
  const correlation = data?.campaign_correlation;
  const claims = data?.claims || [];
  const citations = data?.rag_citations || [];

  return (
    <div className="digital-twin-panel ai-investigation-panel">
      {/* Top Banner */}
      <div className="twin-banner">
        <div>
          <h2>Multi-Agent Cybersecurity Investigation & Attribution</h2>
          <p>
            Evidence-grounded multi-agent reasoning, pgvector RAG citations, and threat actor attribution.
          </p>
        </div>
        <div className="twin-banner-actions">
          <button
            type="button"
            className="phase-action"
            disabled={loading}
            onClick={fetchInvestigation}
          >
            {loading ? 'Analyzing…' : 'Refresh AI Analysis'}
          </button>
        </div>
      </div>

      {/* Orchestrator Metrics Strip */}
      <div className="twin-metrics">
        <div>
          <span>Attributed Actor</span>
          <strong style={{ color: attribution?.threat_actor !== 'TA-UNKNOWN' ? '#ef4444' : '#94a3b8' }}>
            {attribution?.threat_actor || 'UNKNOWN'}
          </strong>
        </div>
        <div>
          <span>Confidence</span>
          <strong style={{ textTransform: 'uppercase', color: attribution?.confidence_level === 'high' ? '#ef4444' : attribution?.confidence_level === 'medium' ? '#fbbf24' : '#38bdf8' }}>
            {attribution?.confidence_level || 'UNKNOWN'} ({attribution?.confidence_score || 0}%)
          </strong>
        </div>
        <div>
          <span>Grounded Claims</span>
          <strong>{claims.length} Claims</strong>
        </div>
        <div>
          <span>RAG Citations</span>
          <strong>{citations.length} Sources</strong>
        </div>
        <div>
          <span>Campaign Clustered</span>
          <strong style={{ color: correlation?.is_clustered ? '#fb923c' : undefined }}>
            {correlation?.is_clustered ? 'YES' : 'STANDALONE'}
          </strong>
        </div>
      </div>

      {/* Sub-tabs Navigation */}
      <div className="twin-subtabs">
        <button
          type="button"
          className={activeSubTab === 'pipeline' ? 'active' : ''}
          onClick={() => setActiveSubTab('pipeline')}
        >
          Multi-Agent Pipeline & Claims ({claims.length})
        </button>
        <button
          type="button"
          className={activeSubTab === 'attribution' ? 'active' : ''}
          onClick={() => setActiveSubTab('attribution')}
        >
          Threat Actor Attribution & Campaigns
        </button>
        <button
          type="button"
          className={activeSubTab === 'qa' ? 'active' : ''}
          onClick={() => setActiveSubTab('qa')}
        >
          Interactive Cybersecurity Q&A (RAG)
        </button>
      </div>

      {/* SUBTAB 1: Multi-Agent Pipeline & Grounded Claims */}
      {activeSubTab === 'pipeline' && (
        <div className="dna-fingerprint-view">
          {/* Blind Spots Banner */}
          {data?.orchestrator_plan?.blind_spots && data.orchestrator_plan.blind_spots.length > 0 && (
            <div className="blind-spot-banner" style={{ background: '#1e293b', border: '1px solid #f59e0b', borderRadius: '8px', padding: '12px 16px', marginBottom: '20px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#f59e0b', fontWeight: 600 }}>
                <span>⚠️ Analysis Coverage & Environment Blind-Spot Disclosure:</span>
              </div>
              <ul style={{ margin: '8px 0 0 20px', color: '#cbd5e1', fontSize: '0.88rem' }}>
                {data.orchestrator_plan.blind_spots.map((bs, i) => (
                  <li key={i}>{bs}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Grounded Claims List */}
          <div className="vector-card">
            <h3>Verified Multi-Agent Claims & Evidence Citations</h3>
            <p className="hint">
              Every factual claim is strictly linked to verified static findings or immutable artifact records. Uncited claims are blocked.
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', marginTop: '16px' }}>
              {claims.map((c) => {
                const statusColor =
                  c.evidence_status === 'factual'
                    ? '#10b981'
                    : c.evidence_status === 'inferred'
                    ? '#38bdf8'
                    : c.evidence_status === 'hypothesized'
                    ? '#fbbf24'
                    : '#ef4444';

                return (
                  <div
                    key={c.claim_id}
                    style={{
                      background: '#0f172a',
                      border: `1px solid ${c.evidence_status === 'unsupported' ? '#ef4444' : '#334155'}`,
                      borderRadius: '8px',
                      padding: '12px 16px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                      <span className="mono" style={{ fontSize: '0.78rem', color: '#94a3b8' }}>
                        Node: {c.agent_node}
                      </span>
                      <span
                        style={{
                          fontSize: '0.75rem',
                          fontWeight: 700,
                          textTransform: 'uppercase',
                          color: statusColor,
                          background: `${statusColor}22`,
                          padding: '2px 8px',
                          borderRadius: '4px',
                        }}
                      >
                        {c.evidence_status}
                      </span>
                    </div>

                    <div style={{ color: '#f8fafc', fontSize: '0.92rem', lineHeight: '1.4' }}>
                      {c.statement}
                    </div>

                    {/* Citations */}
                    <div style={{ marginTop: '8px', display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' }}>
                      {c.cited_finding_ids.map((fid) => (
                        <span key={fid} className="badge badge-static" style={{ fontSize: '0.75rem' }}>
                          Finding: {fid.slice(0, 8)}…
                        </span>
                      ))}
                      {c.cited_evidence_ids.map((eid) => (
                        <span key={eid} className="badge badge-observed" style={{ fontSize: '0.75rem' }}>
                          Evidence: {eid.slice(0, 8)}…
                        </span>
                      ))}
                    </div>

                    {c.uncertainty && (
                      <div style={{ marginTop: '6px', fontSize: '0.78rem', color: '#64748b', fontStyle: 'italic' }}>
                        {c.uncertainty}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* RAG Knowledge Citations */}
          {citations.length > 0 && (
            <div className="feature-mask-card" style={{ marginTop: '20px' }}>
              <h3>Cybersecurity RAG Knowledge Base Citations</h3>
              <p className="hint">
                Semantic retrieval from the curated MITRE ATT&CK Mobile corpus and Threat Actor dossiers.
              </p>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginTop: '14px' }}>
                {citations.map((cit) => (
                  <div
                    key={cit.doc_id}
                    style={{
                      background: '#0f172a',
                      border: '1px solid #1e293b',
                      borderRadius: '6px',
                      padding: '10px 14px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <strong style={{ color: '#38bdf8', fontSize: '0.88rem' }}>{cit.title}</strong>
                      <span className="badge" style={{ background: '#334155', color: '#cbd5e1' }}>
                        {cit.doc_type}
                      </span>
                    </div>
                    {cit.snippet && (
                      <div style={{ color: '#94a3b8', fontSize: '0.82rem', marginTop: '4px', lineHeight: '1.3' }}>
                        {cit.snippet}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUBTAB 2: Threat Actor Attribution & Campaigns */}
      {activeSubTab === 'attribution' && (
        <div className="similar-samples-view">
          {/* Attributed Threat Actor Card */}
          <div className="candidate-card" style={{ border: attribution?.threat_actor !== 'TA-UNKNOWN' ? '1px solid #ef4444' : '1px solid #334155' }}>
            <div className="candidate-header">
              <div>
                <span className="mono" style={{ color: '#94a3b8', fontSize: '0.8rem' }}>
                  THREAT ACTOR DOSSIER ATTRIBUTION
                </span>
                <h3 style={{ margin: '4px 0', color: attribution?.threat_actor !== 'TA-UNKNOWN' ? '#f87171' : '#f8fafc' }}>
                  {attribution?.actor_name || 'Unknown Threat Actor'} ({attribution?.threat_actor})
                </h3>
              </div>
              <div>
                <span
                  style={{
                    fontSize: '0.85rem',
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    color: attribution?.confidence_level === 'high' ? '#ef4444' : attribution?.confidence_level === 'medium' ? '#fbbf24' : '#38bdf8',
                    background: '#0f172a',
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: '1px solid currentColor',
                  }}
                >
                  {attribution?.confidence_level} Confidence ({attribution?.confidence_score}%)
                </span>
              </div>
            </div>

            {/* Confidence Progress Bar */}
            <div style={{ margin: '14px 0' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', color: '#94a3b8', marginBottom: '4px' }}>
                <span>Attribution Evidence Strength</span>
                <span>{attribution?.confidence_score}%</span>
              </div>
              <div style={{ height: '8px', background: '#0f172a', borderRadius: '4px', overflow: 'hidden' }}>
                <div
                  style={{
                    width: `${attribution?.confidence_score || 0}%`,
                    height: '100%',
                    background: attribution?.confidence_level === 'high' ? '#ef4444' : attribution?.confidence_level === 'medium' ? '#fbbf24' : '#38bdf8',
                    transition: 'width 0.5s ease',
                  }}
                />
              </div>
            </div>

            {/* Supporting & Conflicting Evidence */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginTop: '16px' }}>
              <div style={{ background: '#0f172a', padding: '12px', borderRadius: '6px', border: '1px solid #10b98133' }}>
                <strong style={{ color: '#10b981', fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  ✓ Supporting Evidence:
                </strong>
                <ul style={{ margin: '8px 0 0 16px', color: '#cbd5e1', fontSize: '0.84rem' }}>
                  {attribution?.supporting_evidence?.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </div>

              <div style={{ background: '#0f172a', padding: '12px', borderRadius: '6px', border: '1px solid #ef444433' }}>
                <strong style={{ color: '#ef4444', fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  ✕ Conflicting Indicators / Counter-Evidence:
                </strong>
                <ul style={{ margin: '8px 0 0 16px', color: '#cbd5e1', fontSize: '0.84rem' }}>
                  {attribution?.conflicting_evidence?.length ? (
                    attribution.conflicting_evidence.map((c, i) => <li key={i}>{c}</li>)
                  ) : (
                    <li>No conflicting counter-indicators observed.</li>
                  )}
                </ul>
              </div>
            </div>

            {/* Attribution Caveats */}
            {attribution?.attribution_caveats && attribution.attribution_caveats.length > 0 && (
              <div style={{ marginTop: '16px', background: '#0f172a', padding: '10px 14px', borderRadius: '6px', border: '1px solid #334155' }}>
                <strong style={{ color: '#fbbf24', fontSize: '0.82rem' }}>Attribution Caveats & Methodological Limits:</strong>
                <ul style={{ margin: '6px 0 0 16px', color: '#94a3b8', fontSize: '0.8rem' }}>
                  {attribution.attribution_caveats.map((cav, i) => (
                    <li key={i}>{cav}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Campaign Correlation & Graph Projection */}
          <div className="candidate-card" style={{ marginTop: '20px' }}>
            <div className="candidate-header">
              <div>
                <span className="mono" style={{ color: '#94a3b8', fontSize: '0.8rem' }}>
                  CAMPAIGN INFRASTRUCTURE CORRELATION
                </span>
                <h3 style={{ margin: '4px 0', color: '#38bdf8' }}>
                  {correlation?.campaign_name || 'Stand-Alone Sample'}
                </h3>
              </div>
              <div>
                <span className="badge" style={{ background: correlation?.is_clustered ? '#fb923c' : '#334155', color: '#fff' }}>
                  {correlation?.is_clustered ? 'CLUSTERED CAMPAIGN' : 'STAND-ALONE'}
                </span>
              </div>
            </div>

            {/* Shared Indicators */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginTop: '12px' }}>
              <div>
                <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>Shared C2 Infrastructure:</span>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '4px' }}>
                  {correlation?.shared_c2_indicators?.length ? (
                    correlation.shared_c2_indicators.map((c2) => (
                      <span key={c2} className="badge badge-observed mono" style={{ fontSize: '0.78rem' }}>
                        {c2}
                      </span>
                    ))
                  ) : (
                    <span style={{ color: '#64748b', fontSize: '0.82rem' }}>None identified</span>
                  )}
                </div>
              </div>

              <div>
                <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>Shared Signing Certificates:</span>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '4px' }}>
                  {correlation?.shared_certificates?.length ? (
                    correlation.shared_certificates.map((cert) => (
                      <span key={cert} className="badge badge-static mono" style={{ fontSize: '0.78rem' }}>
                        {cert.slice(0, 16)}…
                      </span>
                    ))
                  ) : (
                    <span style={{ color: '#64748b', fontSize: '0.82rem' }}>None identified</span>
                  )}
                </div>
              </div>
            </div>

            {/* Linked Investigations Table */}
            {correlation?.linked_investigations && correlation.linked_investigations.length > 0 && (
              <div style={{ marginTop: '16px' }}>
                <span style={{ fontSize: '0.82rem', fontWeight: 600, color: '#f8fafc' }}>
                  Linked APK Investigations in Campaign:
                </span>
                <table className="summary-table" style={{ marginTop: '8px', width: '100%' }}>
                  <thead>
                    <tr>
                      <th>Investigation ID</th>
                      <th>Relationship</th>
                      <th>Similarity</th>
                      <th>Shared Correlation Indicator</th>
                    </tr>
                  </thead>
                  <tbody>
                    {correlation.linked_investigations.map((link, idx) => (
                      <tr key={idx}>
                        <td className="mono" style={{ fontSize: '0.8rem' }}>{link.investigation_id.slice(0, 8)}…</td>
                        <td>
                          <span className="badge" style={{ background: '#1e293b', color: '#38bdf8', fontSize: '0.75rem' }}>
                            {link.relationship}
                          </span>
                        </td>
                        <td>
                          <strong style={{ color: '#10b981' }}>{Math.round(link.similarity_score * 100)}%</strong>
                        </td>
                        <td style={{ fontSize: '0.82rem', color: '#cbd5e1' }}>
                          {link.shared_indicators.join(', ')}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Campaign Relationship Graph Preview */}
            {campaigns && campaigns.graph_nodes.length > 0 && (
              <div style={{ marginTop: '20px', background: '#0f172a', padding: '14px', borderRadius: '8px', border: '1px solid #1e293b' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
                  <strong style={{ color: '#38bdf8', fontSize: '0.88rem' }}>Campaign Relationship Graph Nodes & Edges:</strong>
                  <span className="mono" style={{ fontSize: '0.75rem', color: '#94a3b8' }}>
                    {campaigns.graph_nodes.length} Nodes · {campaigns.graph_edges.length} Edges
                  </span>
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                  {campaigns.graph_nodes.map((node) => {
                    const nodeBg =
                      node.node_type === 'threat_actor'
                        ? '#ef4444'
                        : node.node_type === 'c2_domain' || node.node_type === 'c2_ip'
                        ? '#fb923c'
                        : node.node_type === 'certificate'
                        ? '#818cf8'
                        : '#38bdf8';

                    return (
                      <div
                        key={node.id}
                        style={{
                          background: `${nodeBg}22`,
                          border: `1px solid ${nodeBg}`,
                          color: '#f8fafc',
                          borderRadius: '6px',
                          padding: '6px 10px',
                          fontSize: '0.8rem',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px',
                        }}
                      >
                        <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: nodeBg }} />
                        <span style={{ fontWeight: 600 }}>{node.label}</span>
                        <span className="mono" style={{ fontSize: '0.7rem', color: '#94a3b8' }}>({node.node_type})</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* SUBTAB 3: Interactive Cybersecurity Q&A (RAG) */}
      {activeSubTab === 'qa' && (
        <div className="threat-memory-view">
          <div className="review-action-card">
            <h3>Interactive Evidence-Grounded Q&A (RAG)</h3>
            <p className="hint">
              Query this APK's verified findings and cybersecurity knowledge base. Every answer includes citations to Finding IDs and Evidence IDs.
            </p>

            {/* Quick Prompt Pills */}
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', margin: '14px 0' }}>
              {[
                'Does this APK abuse Accessibility Services?',
                'What C2 domains or IPs were observed in this sample?',
                'Which threat actor is linked to this malware?',
                'Are there any evasive native libraries or anti-analysis techniques?',
              ].map((qp, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => handleAsk(undefined, qp)}
                  disabled={asking}
                  style={{
                    background: '#1e293b',
                    border: '1px solid #334155',
                    color: '#cbd5e1',
                    borderRadius: '16px',
                    padding: '4px 12px',
                    fontSize: '0.78rem',
                    cursor: 'pointer',
                  }}
                >
                  💬 {qp}
                </button>
              ))}
            </div>

            {/* Input Form */}
            <form onSubmit={handleAsk} style={{ display: 'flex', gap: '10px', marginTop: '10px' }}>
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask a technical or forensic question regarding this APK..."
                disabled={asking}
                style={{
                  flex: 1,
                  background: '#0f172a',
                  border: '1px solid #334155',
                  color: '#f8fafc',
                  padding: '10px 14px',
                  borderRadius: '6px',
                  fontSize: '0.9rem',
                }}
              />
              <button
                type="submit"
                className="phase-action"
                disabled={asking || !question.trim()}
              >
                {asking ? 'Inquiring…' : 'Submit Query'}
              </button>
            </form>

            {qaError && (
              <div style={{ color: '#ef4444', fontSize: '0.85rem', marginTop: '8px' }}>
                {qaError}
              </div>
            )}
          </div>

          {/* Q&A Responses List */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px', marginTop: '20px' }}>
            {qaHistory.map((item) => (
              <div
                key={item.id}
                style={{
                  background: '#1e293b',
                  border: '1px solid #334155',
                  borderRadius: '8px',
                  padding: '16px',
                }}
              >
                <div style={{ color: '#38bdf8', fontWeight: 600, fontSize: '0.95rem', marginBottom: '8px' }}>
                  Q: {item.question}
                </div>

                <div style={{ color: '#f8fafc', fontSize: '0.9rem', whiteSpace: 'pre-wrap', lineHeight: '1.5' }}>
                  {item.answer}
                </div>

                {/* Citations Footer */}
                <div style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid #334155', display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Verified Citations:</span>
                  {item.cited_finding_ids.map((fid) => (
                    <span key={fid} className="badge badge-static" style={{ fontSize: '0.72rem' }}>
                      Finding: {fid.slice(0, 8)}…
                    </span>
                  ))}
                  {item.cited_evidence_ids.map((eid) => (
                    <span key={eid} className="badge badge-observed" style={{ fontSize: '0.72rem' }}>
                      Evidence: {eid.slice(0, 8)}…
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
