import React, { useState, useEffect, useCallback } from 'react';
import type {
  ThreatFeedStatus,
  ThreatFeedMatchesResponse,
  ThreatMemorySummary,
  ThreatFeedIndicator,
  ThreatMemoryVariant,
} from './contracts';
import { apiGet, apiPost } from './contracts';

interface Props {
  investigationId: string;
  token: string;
}

export function ThreatFeedPanel({ investigationId, token }: Props) {
  const [feedStatus, setFeedStatus] = useState<ThreatFeedStatus | null>(null);
  const [feedMatches, setFeedMatches] = useState<ThreatFeedMatchesResponse | null>(null);
  const [memorySummary, setMemorySummary] = useState<ThreatMemorySummary | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [syncing, setSyncing] = useState<boolean>(false);
  const [learning, setLearning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  // Learn form state
  const [showLearnModal, setShowLearnModal] = useState<boolean>(false);
  const [verdict, setVerdict] = useState<string>('malicious');
  const [malwareFamily, setMalwareFamily] = useState<string>('');
  const [threatActor, setThreatActor] = useState<string>('');
  const [confidence, setConfidence] = useState<number>(0.95);
  const [traitsInput, setTraitsInput] = useState<string>('overlay_attack, sms_stealer');
  const [analystNotes, setAnalystNotes] = useState<string>('Analyst confirmed malicious banking trojan variant.');

  const fetchData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusRes, matchesRes, memoryRes] = await Promise.all([
        apiGet<ThreatFeedStatus>('/api/v1/threat-feeds/status', token),
        apiGet<ThreatFeedMatchesResponse>(`/api/v1/investigations/${investigationId}/threat-feed-matches`, token),
        apiGet<ThreatMemorySummary>(`/api/v1/investigations/${investigationId}/threat-memory`, token),
      ]);
      setFeedStatus(statusRes);
      setFeedMatches(matchesRes);
      setMemorySummary(memoryRes);
    } catch (err: any) {
      setError(err?.message || 'Failed to fetch threat intelligence and memory telemetry.');
    } finally {
      setLoading(false);
    }
  }, [investigationId, token]);

  useEffect(() => {
    void fetchData();
  }, [fetchData]);

  const handleSyncFeeds = async () => {
    setSyncing(true);
    setError(null);
    setActionSuccess(null);
    try {
      const result: any = await apiPost('/api/v1/threat-feeds/sync', token, {});
      setActionSuccess(`Feeds synchronized: ${result.total_added || 0} added, ${result.total_updated || 0} updated.`);
      await fetchData();
    } catch (err: any) {
      setError(err?.message || 'Feed sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  const handleLearnSpecimen = async (e: React.FormEvent) => {
    e.preventDefault();
    setLearning(true);
    setError(null);
    setActionSuccess(null);
    try {
      const traits = traitsInput
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);

      const payload = {
        verdict,
        malware_family: malwareFamily || null,
        threat_actor: threatActor || null,
        confidence,
        behavioral_traits: traits,
        analyst_notes: analystNotes,
        source_trigger: 'analyst_confirmation',
      };

      const result: any = await apiPost(
        `/api/v1/investigations/${investigationId}/threat-memory/learn`,
        token,
        payload
      );

      setActionSuccess(
        `Investigation committed to Threat Memory Bank with cryptographic custody event. ${
          result.finding_emitted ? 'Known variant finding emitted!' : ''
        }`
      );
      setShowLearnModal(false);
      await fetchData();
    } catch (err: any) {
      setError(err?.message || 'Failed to learn specimen into Threat Memory Bank.');
    } finally {
      setLearning(false);
    }
  };

  if (loading && !feedStatus) {
    return (
      <div className="panel-loading" style={{ padding: '24px', textAlign: 'center' }}>
        <p>Loading Live Threat Feeds and Threat Memory Bank telemetry...</p>
      </div>
    );
  }

  return (
    <div className="threat-feed-panel" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Header and Controls */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px',
          background: 'rgba(255, 255, 255, 0.03)',
          padding: '16px 20px',
          borderRadius: '8px',
          border: '1px solid rgba(255, 255, 255, 0.08)',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span
              style={{
                display: 'inline-block',
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                backgroundColor: '#10b981',
                boxShadow: '0 0 8px #10b981',
              }}
            />
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 600 }}>
              Live Threat Intelligence & Continuous Threat Memory
            </h3>
          </div>
          <p style={{ margin: '4px 0 0', fontSize: '0.85rem', color: '#94a3b8' }}>
            Automated ingestion from MalwareBazaar, URLhaus, AbuseIPDB, & Curated Baselines with pgvector variant learning.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '10px' }}>
          <button
            type="button"
            className="phase-action"
            onClick={handleSyncFeeds}
            disabled={syncing}
            style={{
              padding: '8px 16px',
              fontSize: '0.85rem',
              backgroundColor: syncing ? '#475569' : '#0284c7',
              color: '#ffffff',
              border: 'none',
              borderRadius: '6px',
              cursor: syncing ? 'not-allowed' : 'pointer',
              fontWeight: 500,
            }}
          >
            {syncing ? 'Syncing Feeds...' : 'Sync Global Feeds'}
          </button>

          <button
            type="button"
            className="phase-action"
            onClick={() => setShowLearnModal(true)}
            style={{
              padding: '8px 16px',
              fontSize: '0.85rem',
              backgroundColor: '#10b981',
              color: '#ffffff',
              border: 'none',
              borderRadius: '6px',
              cursor: 'pointer',
              fontWeight: 500,
            }}
          >
            + Learn into Threat Memory
          </button>
        </div>
      </div>

      {error && (
        <div className="notice error inside" style={{ margin: 0 }}>
          {error}
        </div>
      )}

      {actionSuccess && (
        <div className="notice inside" style={{ margin: 0, backgroundColor: 'rgba(16, 185, 129, 0.1)', borderColor: '#10b981', color: '#10b981' }}>
          {actionSuccess}
        </div>
      )}

      {/* Global Threat Feed Telemetry Cards */}
      {feedStatus && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '14px' }}>
          <div
            style={{
              background: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid rgba(255, 255, 255, 0.06)',
              borderRadius: '6px',
              padding: '14px',
            }}
          >
            <div style={{ fontSize: '0.75rem', color: '#94a3b8', textTransform: 'uppercase' }}>Total Global Indicators</div>
            <div style={{ fontSize: '1.5rem', fontWeight: 700, margin: '4px 0', color: '#38bdf8' }}>
              {feedStatus.total_indicators.toLocaleString()}
            </div>
            <div style={{ fontSize: '0.75rem', color: '#64748b' }}>
              Last Sync: {feedStatus.last_sync ? new Date(feedStatus.last_sync).toLocaleTimeString() : 'Recent'}
            </div>
          </div>

          {Object.entries(feedStatus.providers).map(([pName, pData]) => (
            <div
              key={pName}
              style={{
                background: 'rgba(255, 255, 255, 0.02)',
                border: '1px solid rgba(255, 255, 255, 0.06)',
                borderRadius: '6px',
                padding: '14px',
              }}
            >
              <div style={{ fontSize: '0.75rem', color: '#94a3b8', textTransform: 'uppercase' }}>
                {pName === 'garud_curated' ? 'Curated Baseline' : pName}
              </div>
              <div style={{ fontSize: '1.5rem', fontWeight: 700, margin: '4px 0', color: '#f8fafc' }}>
                {pData.count.toLocaleString()}
              </div>
              <div style={{ fontSize: '0.75rem', color: '#10b981' }}>Live Verified Feed</div>
            </div>
          ))}
        </div>
      )}

      {/* Cross-Referenced Feed Matches for Current Specimen */}
      <div
        style={{
          background: 'rgba(255, 255, 255, 0.02)',
          border: '1px solid rgba(255, 255, 255, 0.06)',
          borderRadius: '8px',
          padding: '18px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
          <div>
            <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>Specimen Global Threat Feed Matches</h4>
            <p style={{ margin: '2px 0 0', fontSize: '0.8rem', color: '#94a3b8' }}>
              Cross-referencing extracted APK hashes, C2 domains, malicious URLs, and IPs with live feeds.
            </p>
          </div>
          <span
            style={{
              padding: '4px 10px',
              borderRadius: '12px',
              fontSize: '0.75rem',
              fontWeight: 600,
              backgroundColor: (feedMatches?.matches_count || 0) > 0 ? 'rgba(239, 68, 68, 0.15)' : 'rgba(16, 185, 129, 0.15)',
              color: (feedMatches?.matches_count || 0) > 0 ? '#ef4444' : '#10b981',
            }}
          >
            {feedMatches?.matches_count || 0} Indicator Match(es)
          </span>
        </div>

        {feedMatches?.matches && feedMatches.matches.length > 0 ? (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.1)', textAlign: 'left', color: '#94a3b8' }}>
                  <th style={{ padding: '8px 10px' }}>Indicator Value</th>
                  <th style={{ padding: '8px 10px' }}>Type</th>
                  <th style={{ padding: '8px 10px' }}>Provider</th>
                  <th style={{ padding: '8px 10px' }}>Threat Family</th>
                  <th style={{ padding: '8px 10px' }}>Severity</th>
                  <th style={{ padding: '8px 10px' }}>Confidence</th>
                  <th style={{ padding: '8px 10px' }}>Tags</th>
                </tr>
              </thead>
              <tbody>
                {feedMatches.matches.map((m: ThreatFeedIndicator) => (
                  <tr key={m.id} style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.04)' }}>
                    <td style={{ padding: '10px', fontFamily: 'monospace', maxWidth: '240px', wordBreak: 'break-all' }}>
                      {m.indicator_value}
                    </td>
                    <td style={{ padding: '10px' }}>
                      <span className="kind static" style={{ fontSize: '0.75rem' }}>{m.indicator_type}</span>
                    </td>
                    <td style={{ padding: '10px', textTransform: 'capitalize' }}>{m.provider}</td>
                    <td style={{ padding: '10px', fontWeight: 600, color: '#f8fafc' }}>
                      {m.threat_family || 'Generic Malware'}
                    </td>
                    <td style={{ padding: '10px' }}>
                      <span
                        className={`severity ${m.severity}`}
                        style={{ padding: '2px 8px', borderRadius: '4px', fontSize: '0.75rem' }}
                      >
                        {m.severity.toUpperCase()}
                      </span>
                    </td>
                    <td style={{ padding: '10px' }}>{Math.round(m.confidence * 100)}%</td>
                    <td style={{ padding: '10px' }}>
                      <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                        {m.tags.slice(0, 3).map((t, i) => (
                          <span
                            key={i}
                            style={{
                              fontSize: '0.7rem',
                              padding: '2px 6px',
                              borderRadius: '4px',
                              backgroundColor: 'rgba(255, 255, 255, 0.05)',
                              color: '#94a3b8',
                            }}
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ padding: '20px', textAlign: 'center', color: '#94a3b8', fontSize: '0.9rem' }}>
            No global threat feed indicator matches detected for this APK specimen.
          </div>
        )}
      </div>

      {/* Expanded Threat Memory Bank & Nearest Variants Radar */}
      <div
        style={{
          background: 'rgba(255, 255, 255, 0.02)',
          border: '1px solid rgba(255, 255, 255, 0.06)',
          borderRadius: '8px',
          padding: '18px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px', flexWrap: 'wrap', gap: '8px' }}>
          <div>
            <h4 style={{ margin: 0, fontSize: '1rem', fontWeight: 600 }}>Threat Memory Knowledge Bank (pgvector 64-D)</h4>
            <p style={{ margin: '2px 0 0', fontSize: '0.8rem', color: '#94a3b8' }}>
              Continuous variant learning engine matching nearest specimen DNA fingerprints with HNSW indexing.
            </p>
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <span
              style={{
                padding: '4px 10px',
                borderRadius: '12px',
                fontSize: '0.75rem',
                fontWeight: 600,
                backgroundColor: memorySummary?.is_committed ? 'rgba(16, 185, 129, 0.15)' : 'rgba(234, 179, 8, 0.15)',
                color: memorySummary?.is_committed ? '#10b981' : '#eab308',
              }}
            >
              {memorySummary?.is_committed ? '✓ SPECIMEN COMMITTED' : 'UNCOMMITTED TO BANK'}
            </span>

            {memorySummary?.known_variant_detected && (
              <span
                style={{
                  padding: '4px 10px',
                  borderRadius: '12px',
                  fontSize: '0.75rem',
                  fontWeight: 700,
                  backgroundColor: 'rgba(239, 68, 68, 0.2)',
                  color: '#ef4444',
                  border: '1px solid #ef4444',
                }}
              >
                ⚠ KNOWN VARIANT DETECTED (≥90%)
              </span>
            )}
          </div>
        </div>

        {memorySummary?.is_committed && memorySummary.committed_entry && (
          <div
            style={{
              padding: '12px 16px',
              backgroundColor: 'rgba(16, 185, 129, 0.04)',
              border: '1px solid rgba(16, 185, 129, 0.2)',
              borderRadius: '6px',
              marginBottom: '16px',
              fontSize: '0.85rem',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
              <div>
                <strong>Committed Verdict:</strong>{' '}
                <span style={{ textTransform: 'uppercase', color: '#10b981', fontWeight: 600 }}>
                  {memorySummary.committed_entry.verdict}
                </span>
                {memorySummary.committed_entry.malware_family && (
                  <span style={{ marginLeft: '12px' }}>
                    <strong>Family:</strong> {memorySummary.committed_entry.malware_family}
                  </span>
                )}
                {memorySummary.committed_entry.threat_actor && (
                  <span style={{ marginLeft: '12px' }}>
                    <strong>Actor:</strong> {memorySummary.committed_entry.threat_actor}
                  </span>
                )}
              </div>
              <div style={{ color: '#94a3b8', fontSize: '0.75rem' }}>
                Custody Chain Verified · {memorySummary.committed_entry.created_at ? new Date(memorySummary.committed_entry.created_at).toLocaleString() : ''}
              </div>
            </div>
            {memorySummary.committed_entry.analyst_notes && (
              <p style={{ margin: '6px 0 0', color: '#cbd5e1', fontStyle: 'italic' }}>
                "{memorySummary.committed_entry.analyst_notes}"
              </p>
            )}
          </div>
        )}

        <h5 style={{ margin: '14px 0 8px', fontSize: '0.9rem', color: '#f8fafc' }}>
          Nearest DNA Variants Radar (Cosine Similarity Threshold ≥ 70%)
        </h5>

        {memorySummary?.variants && memorySummary.variants.length > 0 ? (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.1)', textAlign: 'left', color: '#94a3b8' }}>
                  <th style={{ padding: '8px 10px' }}>Sample SHA-256</th>
                  <th style={{ padding: '8px 10px' }}>Package Name</th>
                  <th style={{ padding: '8px 10px' }}>Family / Actor</th>
                  <th style={{ padding: '8px 10px' }}>Verdict</th>
                  <th style={{ padding: '8px 10px' }}>DNA Cosine Match</th>
                  <th style={{ padding: '8px 10px' }}>Classification</th>
                </tr>
              </thead>
              <tbody>
                {memorySummary.variants.map((v: ThreatMemoryVariant) => {
                  const matchPct = Math.round(v.similarity * 100);
                  const isHighVariant = v.similarity >= 0.90;
                  return (
                    <tr key={v.memory_id} style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.04)' }}>
                      <td style={{ padding: '10px', fontFamily: 'monospace' }}>
                        {v.sample_sha256.slice(0, 16)}...
                      </td>
                      <td style={{ padding: '10px' }}>{v.package_name}</td>
                      <td style={{ padding: '10px', fontWeight: 600 }}>
                        {v.malware_family || v.threat_actor || 'Unknown Specimen'}
                      </td>
                      <td style={{ padding: '10px', textTransform: 'capitalize' }}>{v.verdict}</td>
                      <td style={{ padding: '10px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <div
                            style={{
                              width: '80px',
                              height: '6px',
                              backgroundColor: 'rgba(255, 255, 255, 0.1)',
                              borderRadius: '3px',
                              overflow: 'hidden',
                            }}
                          >
                            <div
                              style={{
                                width: `${matchPct}%`,
                                height: '100%',
                                backgroundColor: isHighVariant ? '#ef4444' : '#38bdf8',
                              }}
                            />
                          </div>
                          <span style={{ fontWeight: 600, color: isHighVariant ? '#ef4444' : '#38bdf8' }}>
                            {matchPct}%
                          </span>
                        </div>
                      </td>
                      <td style={{ padding: '10px' }}>
                        {isHighVariant ? (
                          <span
                            style={{
                              padding: '2px 8px',
                              borderRadius: '4px',
                              fontSize: '0.75rem',
                              fontWeight: 700,
                              backgroundColor: 'rgba(239, 68, 68, 0.2)',
                              color: '#ef4444',
                            }}
                          >
                            KNOWN VARIANT
                          </span>
                        ) : (
                          <span
                            style={{
                              padding: '2px 8px',
                              borderRadius: '4px',
                              fontSize: '0.75rem',
                              backgroundColor: 'rgba(56, 189, 248, 0.1)',
                              color: '#38bdf8',
                            }}
                          >
                            SIMILAR SPECIMEN
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ padding: '20px', textAlign: 'center', color: '#94a3b8', fontSize: '0.9rem' }}>
            No prior variant specimens found with ≥70% cosine similarity.
          </div>
        )}
      </div>

      {/* Learn Modal */}
      {showLearnModal && (
        <div
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            backdropFilter: 'blur(4px)',
          }}
        >
          <div
            style={{
              backgroundColor: '#0f172a',
              border: '1px solid rgba(255, 255, 255, 0.15)',
              borderRadius: '10px',
              padding: '24px',
              maxWidth: '540px',
              width: '90%',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.5)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <h3 style={{ margin: 0, fontSize: '1.15rem' }}>Commit Specimen to Threat Memory Bank</h3>
              <button
                type="button"
                onClick={() => setShowLearnModal(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '1.2rem', cursor: 'pointer' }}
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleLearnSpecimen} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.8rem', color: '#94a3b8', marginBottom: '4px' }}>
                  Verdict
                </label>
                <select
                  value={verdict}
                  onChange={(e) => setVerdict(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    background: '#1e293b',
                    color: '#f8fafc',
                    border: '1px solid rgba(255, 255, 255, 0.1)',
                  }}
                >
                  <option value="malicious">Malicious</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="benign">Benign</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: '#94a3b8', marginBottom: '4px' }}>
                    Malware Family
                  </label>
                  <input
                    type="text"
                    value={malwareFamily}
                    onChange={(e) => setMalwareFamily(e.target.value)}
                    placeholder="e.g. FluBot, SharkBot"
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      background: '#1e293b',
                      color: '#f8fafc',
                      border: '1px solid rgba(255, 255, 255, 0.1)',
                    }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: '#94a3b8', marginBottom: '4px' }}>
                    Threat Actor
                  </label>
                  <input
                    type="text"
                    value={threatActor}
                    onChange={(e) => setThreatActor(e.target.value)}
                    placeholder="e.g. TA-COBALT, Sandworm"
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      background: '#1e293b',
                      color: '#f8fafc',
                      border: '1px solid rgba(255, 255, 255, 0.1)',
                    }}
                  />
                </div>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.8rem', color: '#94a3b8', marginBottom: '4px' }}>
                  Behavioral Traits (comma separated)
                </label>
                <input
                  type="text"
                  value={traitsInput}
                  onChange={(e) => setTraitsInput(e.target.value)}
                  placeholder="overlay_attack, sms_stealer, accessibility_abuse"
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    background: '#1e293b',
                    color: '#f8fafc',
                    border: '1px solid rgba(255, 255, 255, 0.1)',
                  }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.8rem', color: '#94a3b8', marginBottom: '4px' }}>
                  Analyst Verification Notes & Justification
                </label>
                <textarea
                  rows={3}
                  value={analystNotes}
                  onChange={(e) => setAnalystNotes(e.target.value)}
                  placeholder="Detailed rationale for committing this sample to continuous memory..."
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    background: '#1e293b',
                    color: '#f8fafc',
                    border: '1px solid rgba(255, 255, 255, 0.1)',
                    resize: 'vertical',
                  }}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '10px' }}>
                <button
                  type="button"
                  onClick={() => setShowLearnModal(false)}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '6px',
                    border: '1px solid rgba(255, 255, 255, 0.1)',
                    background: 'transparent',
                    color: '#cbd5e1',
                    cursor: 'pointer',
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={learning}
                  style={{
                    padding: '8px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#10b981',
                    color: '#ffffff',
                    fontWeight: 600,
                    cursor: learning ? 'not-allowed' : 'pointer',
                  }}
                >
                  {learning ? 'Learning...' : 'Commit Specimen'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

