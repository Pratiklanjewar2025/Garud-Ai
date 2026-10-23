import React, { useState, useEffect } from 'react';
import {
  InvestigationComparison,
  InvestigationListItem,
  apiGet,
  apiPost,
} from './contracts';

interface ComparisonPanelProps {
  currentInvestigationId: string;
  token: string;
}

export const ComparisonPanel: React.FC<ComparisonPanelProps> = ({
  currentInvestigationId,
  token,
}) => {
  const [investigations, setInvestigations] = useState<InvestigationListItem[]>([]);
  const [baseId, setBaseId] = useState<string>(currentInvestigationId);
  const [targetId, setTargetId] = useState<string>('');
  const [comparison, setComparison] = useState<InvestigationComparison | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [fetchingList, setFetchingList] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'summary' | 'permissions' | 'components' | 'dna' | 'risk'>('summary');

  useEffect(() => {
    loadInvestigations();
  }, [token]);

  useEffect(() => {
    if (currentInvestigationId) {
      setBaseId(currentInvestigationId);
    }
  }, [currentInvestigationId]);

  const loadInvestigations = async () => {
    try {
      setFetchingList(true);
      const data = await apiGet<InvestigationListItem[]>('/api/v1/investigations?limit=50', token);
      setInvestigations(data || []);
      // If there are other investigations, pick the second one as default target
      const others = (data || []).filter((i) => i.id !== currentInvestigationId);
      if (others.length > 0 && !targetId) {
        setTargetId(others[0].id);
      }
    } catch (err: any) {
      setError(`Failed to load investigations list: ${err.message}`);
    } finally {
      setFetchingList(false);
    }
  };

  const handleRunComparison = async () => {
    if (!baseId || !targetId) {
      setError('Please select both a Base specimen and a Target specimen to compare.');
      return;
    }
    try {
      setLoading(true);
      setError(null);
      const res = await apiPost<any, InvestigationComparison>(
        '/api/v1/comparisons',
        token,
        {
          base_investigation_id: baseId,
          target_investigation_id: targetId,
        }
      );
      setComparison(res);
    } catch (err: any) {
      setError(`Comparison failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  const getRelationshipBadgeColor = (rel: string) => {
    switch (rel) {
      case 'EXACT_MATCH':
        return '#00e676';
      case 'KNOWN_VARIANT':
        return '#ff1744';
      case 'SUSPECTED_VARIANT':
        return '#ffb300';
      case 'RELATED_FAMILY':
        return '#00f0ff';
      default:
        return '#94a3b8';
    }
  };

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: '24px',
        color: '#f8fafc',
        fontFamily: 'inherit',
      }}
    >
      {/* Header Banner */}
      <div
        style={{
          background: 'linear-gradient(135deg, rgba(15, 23, 42, 0.95), rgba(6, 182, 212, 0.15))',
          border: '1px solid #1e293b',
          borderRadius: '12px',
          padding: '24px',
          display: 'flex',
          flexDirection: 'column',
          gap: '16px',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <span style={{ fontSize: '1.6rem' }}>⚖️</span>
              <h2 style={{ margin: 0, fontSize: '1.4rem', fontWeight: 700, color: '#f8fafc' }}>
                Multi-APK Side-by-Side Comparison Engine
              </h2>
              <span
                style={{
                  padding: '3px 8px',
                  backgroundColor: 'rgba(0, 240, 255, 0.15)',
                  border: '1px solid rgba(0, 240, 255, 0.4)',
                  borderRadius: '9999px',
                  color: '#00f0ff',
                  fontSize: '0.75rem',
                  fontWeight: 600,
                  letterSpacing: '0.05em',
                }}
              >
                USP 7
              </span>
            </div>
            <p style={{ margin: '6px 0 0 0', color: '#94a3b8', fontSize: '0.9rem' }}>
              Correlate two APK specimens across identity metadata, permission expansions, exported surfaces, 64-D Malware DNA cosine distance, and threat indicators.
            </p>
          </div>

          <button
            onClick={handleRunComparison}
            disabled={loading || !baseId || !targetId}
            style={{
              padding: '10px 20px',
              backgroundColor: loading ? '#334155' : '#00f0ff',
              color: loading ? '#94a3b8' : '#050811',
              border: 'none',
              borderRadius: '8px',
              fontWeight: 700,
              cursor: loading ? 'not-allowed' : 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              boxShadow: '0 0 15px rgba(0, 240, 255, 0.3)',
              transition: 'all 150ms ease',
            }}
          >
            {loading ? 'Analyzing Differences...' : 'Execute Differential Comparison'}
          </button>
        </div>

        {/* Specimen Selectors */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 250px), 1fr))',
            gap: '16px',
            backgroundColor: '#0a0f1d',
            padding: '16px',
            borderRadius: '8px',
            border: '1px solid #1e293b',
          }}
        >
          {/* Base Specimen */}
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 600, color: '#00f0ff', marginBottom: '6px' }}>
              BASE SPECIMEN (ORIGINAL / REFERENCE)
            </label>
            <select
              value={baseId}
              onChange={(e) => setBaseId(e.target.value)}
              style={{
                width: '100%',
                padding: '8px 12px',
                backgroundColor: '#111827',
                border: '1px solid #334155',
                borderRadius: '6px',
                color: '#f8fafc',
                fontSize: '0.85rem',
                outline: 'none',
              }}
            >
              <option value="">Select base investigation...</option>
              {investigations.map((inv) => (
                <option key={`base-${inv.id}`} value={inv.id}>
                  {inv.package_name || inv.label || 'Specimen'} ({inv.id.slice(0, 8)}) — {inv.sample_sha256 ? inv.sample_sha256.slice(0, 10) + '...' : ''}
                </option>
              ))}
            </select>
          </div>

          {/* Target Specimen */}
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 600, color: '#ff1744', marginBottom: '6px' }}>
              TARGET SPECIMEN (MUTATION / COMPARISON)
            </label>
            <select
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              style={{
                width: '100%',
                padding: '8px 12px',
                backgroundColor: '#111827',
                border: '1px solid #334155',
                borderRadius: '6px',
                color: '#f8fafc',
                fontSize: '0.85rem',
                outline: 'none',
              }}
            >
              <option value="">Select target investigation...</option>
              {investigations.map((inv) => (
                <option key={`target-${inv.id}`} value={inv.id}>
                  {inv.package_name || inv.label || 'Specimen'} ({inv.id.slice(0, 8)}) — {inv.sample_sha256 ? inv.sample_sha256.slice(0, 10) + '...' : ''}
                </option>
              ))}
            </select>
          </div>
        </div>

        {error && (
          <div
            style={{
              padding: '12px 16px',
              backgroundColor: 'rgba(255, 23, 68, 0.15)',
              border: '1px solid rgba(255, 23, 68, 0.4)',
              borderRadius: '8px',
              color: '#fca5a5',
              fontSize: '0.85rem',
            }}
          >
            ⚠️ {error}
          </div>
        )}
      </div>

      {/* Comparison Results */}
      {comparison && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Executive Verdict Card */}
          <div
            style={{
              backgroundColor: '#0a0f1d',
              border: '1px solid #1e293b',
              borderRadius: '12px',
              padding: '20px',
              display: 'flex',
              flexDirection: 'column',
              gap: '16px',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <span
                  style={{
                    padding: '6px 14px',
                    borderRadius: '9999px',
                    backgroundColor: 'rgba(255, 255, 255, 0.05)',
                    border: `1px solid ${getRelationshipBadgeColor(comparison.comparison_summary.relationship_type)}`,
                    color: getRelationshipBadgeColor(comparison.comparison_summary.relationship_type),
                    fontWeight: 700,
                    fontSize: '0.9rem',
                    letterSpacing: '0.05em',
                  }}
                >
                  {comparison.comparison_summary.relationship_type.replace('_', ' ')}
                </span>
                <span style={{ fontSize: '1.2rem', fontWeight: 700, color: '#f8fafc' }}>
                  {(comparison.comparison_summary.similarity_score * 100).toFixed(1)}% DNA Similarity
                </span>
              </div>

              <div style={{ display: 'flex', gap: '16px' }}>
                <div style={{ textAlign: 'right' }}>
                  <span style={{ display: 'block', fontSize: '0.75rem', color: '#94a3b8' }}>RISK SCORE DELTA</span>
                  <span
                    style={{
                      fontSize: '1.1rem',
                      fontWeight: 700,
                      color: comparison.risk_assessment_diff.score_delta > 0 ? '#ff1744' : comparison.risk_assessment_diff.score_delta < 0 ? '#00e676' : '#94a3b8',
                    }}
                  >
                    {comparison.risk_assessment_diff.score_delta > 0 ? `+${comparison.risk_assessment_diff.score_delta}` : comparison.risk_assessment_diff.score_delta} pts
                  </span>
                </div>

                <div style={{ textAlign: 'right' }}>
                  <span style={{ display: 'block', fontSize: '0.75rem', color: '#94a3b8' }}>CRITICAL DIFFS</span>
                  <span style={{ fontSize: '1.1rem', fontWeight: 700, color: '#ffb300' }}>
                    {comparison.comparison_summary.critical_differences_count}
                  </span>
                </div>
              </div>
            </div>

            {/* Narrative Box */}
            <div
              style={{
                padding: '12px 16px',
                backgroundColor: 'rgba(6, 182, 212, 0.05)',
                borderLeft: '4px solid #00f0ff',
                borderRadius: '0 8px 8px 0',
                color: '#e2e8f0',
                fontSize: '0.9rem',
                lineHeight: 1.5,
              }}
            >
              {comparison.comparison_summary.narrative}
            </div>
          </div>

          {/* Subtabs Navigation */}
          <div style={{ display: 'flex', gap: '8px', borderBottom: '1px solid #1e293b', paddingBottom: '8px' }}>
            {[
              { id: 'summary', label: 'Identity & Metadata' },
              { id: 'permissions', label: `Permissions (${comparison.permissions_diff.added_count} added)` },
              { id: 'components', label: `Components (${comparison.components_diff.added_count} added)` },
              { id: 'dna', label: 'Malware DNA & Evasion' },
              { id: 'risk', label: 'Risk Factors & ATT&CK' },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as any)}
                style={{
                  padding: '8px 14px',
                  backgroundColor: activeTab === tab.id ? 'rgba(0, 240, 255, 0.15)' : 'transparent',
                  border: activeTab === tab.id ? '1px solid #00f0ff' : '1px solid transparent',
                  borderRadius: '6px',
                  color: activeTab === tab.id ? '#00f0ff' : '#94a3b8',
                  fontSize: '0.85rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Tab 1: Identity & Metadata */}
          {activeTab === 'summary' && (
            <div
              style={{
                backgroundColor: '#0a0f1d',
                border: '1px solid #1e293b',
                borderRadius: '8px',
                overflow: 'hidden',
              }}
            >
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ backgroundColor: '#111827', color: '#94a3b8', textAlign: 'left' }}>
                    <th style={{ padding: '10px 14px' }}>Property</th>
                    <th style={{ padding: '10px 14px' }}>Base Specimen</th>
                    <th style={{ padding: '10px 14px' }}>Target Specimen</th>
                    <th style={{ padding: '10px 14px' }}>Variance</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    { label: 'Package Name', b: comparison.metadata_diff.base.package_name, t: comparison.metadata_diff.target.package_name },
                    { label: 'Version Name', b: comparison.metadata_diff.base.version_name, t: comparison.metadata_diff.target.version_name },
                    { label: 'Version Code', b: comparison.metadata_diff.base.version_code, t: comparison.metadata_diff.target.version_code },
                    { label: 'Min SDK', b: comparison.metadata_diff.base.min_sdk, t: comparison.metadata_diff.target.min_sdk },
                    { label: 'Target SDK', b: comparison.metadata_diff.base.target_sdk, t: comparison.metadata_diff.target.target_sdk },
                    { label: 'File Size', b: `${(comparison.metadata_diff.base.size_bytes || 0) / 1024} KB`, t: `${(comparison.metadata_diff.target.size_bytes || 0) / 1024} KB` },
                    { label: 'SHA-256 Digest', b: comparison.base_sample_sha256?.slice(0, 16) + '...', t: comparison.target_sample_sha256?.slice(0, 16) + '...' },
                  ].map((row, i) => {
                    const isDiff = row.b !== row.t;
                    return (
                      <tr key={i} style={{ borderBottom: '1px solid #1e293b', backgroundColor: isDiff ? 'rgba(255, 179, 0, 0.05)' : 'transparent' }}>
                        <td style={{ padding: '10px 14px', fontWeight: 600, color: '#f8fafc' }}>{row.label}</td>
                        <td style={{ padding: '10px 14px', fontFamily: 'monospace', color: '#94a3b8' }}>{row.b || '—'}</td>
                        <td style={{ padding: '10px 14px', fontFamily: 'monospace', color: isDiff ? '#00f0ff' : '#94a3b8' }}>{row.t || '—'}</td>
                        <td style={{ padding: '10px 14px' }}>
                          {isDiff ? (
                            <span style={{ color: '#ffb300', fontSize: '0.75rem', fontWeight: 600 }}>DIFFERENT</span>
                          ) : (
                            <span style={{ color: '#00e676', fontSize: '0.75rem' }}>IDENTICAL</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Tab 2: Permissions Delta */}
          {activeTab === 'permissions' && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 250px), 1fr))', gap: '16px' }}>
              {/* Added in Target */}
              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#ff1744', fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span>➕</span> Added Permissions ({comparison.permissions_diff.added_count})
                </h4>
                {comparison.permissions_diff.added.length === 0 ? (
                  <p style={{ color: '#64748b', fontSize: '0.85rem' }}>No new permissions requested.</p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {comparison.permissions_diff.added.map((p, i) => (
                      <div
                        key={i}
                        style={{
                          padding: '6px 10px',
                          backgroundColor: 'rgba(255, 23, 68, 0.1)',
                          border: '1px solid rgba(255, 23, 68, 0.3)',
                          borderRadius: '4px',
                          fontFamily: 'monospace',
                          fontSize: '0.8rem',
                          color: '#fca5a5',
                        }}
                      >
                        {p}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Removed from Base */}
              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#00e676', fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span>➖</span> Removed Permissions ({comparison.permissions_diff.removed_count})
                </h4>
                {comparison.permissions_diff.removed.length === 0 ? (
                  <p style={{ color: '#64748b', fontSize: '0.85rem' }}>No permissions were removed.</p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {comparison.permissions_diff.removed.map((p, i) => (
                      <div
                        key={i}
                        style={{
                          padding: '6px 10px',
                          backgroundColor: 'rgba(0, 230, 118, 0.1)',
                          border: '1px solid rgba(0, 230, 118, 0.3)',
                          borderRadius: '4px',
                          fontFamily: 'monospace',
                          fontSize: '0.8rem',
                          color: '#86efac',
                        }}
                      >
                        {p}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 3: Components Delta */}
          {activeTab === 'components' && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 250px), 1fr))', gap: '16px' }}>
              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#ffb300', fontSize: '0.9rem' }}>
                  Added Components ({comparison.components_diff.added_count})
                </h4>
                {comparison.components_diff.added.length === 0 ? (
                  <p style={{ color: '#64748b', fontSize: '0.85rem' }}>No new components added.</p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {comparison.components_diff.added.map((c, i) => (
                      <div key={i} style={{ padding: '6px 10px', backgroundColor: '#111827', borderRadius: '4px', fontFamily: 'monospace', fontSize: '0.8rem', color: '#cbd5e1' }}>
                        {c}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#94a3b8', fontSize: '0.9rem' }}>
                  Removed Components ({comparison.components_diff.removed_count})
                </h4>
                {comparison.components_diff.removed.length === 0 ? (
                  <p style={{ color: '#64748b', fontSize: '0.85rem' }}>No components removed.</p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {comparison.components_diff.removed.map((c, i) => (
                      <div key={i} style={{ padding: '6px 10px', backgroundColor: '#111827', borderRadius: '4px', fontFamily: 'monospace', fontSize: '0.8rem', color: '#94a3b8' }}>
                        {c}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 4: Malware DNA & Evasion */}
          {activeTab === 'dna' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#00f0ff', fontSize: '0.9rem' }}>
                  Malware DNA Feature Variance (64 Dimensions)
                </h4>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                  <div>
                    <h5 style={{ margin: '0 0 8px 0', color: '#00e676', fontSize: '0.8rem' }}>SHARED TRAITS</h5>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                      {comparison.dna_similarity.shared_features.map((f, i) => (
                        <span key={i} style={{ padding: '4px 8px', backgroundColor: 'rgba(0, 230, 118, 0.1)', border: '1px solid rgba(0, 230, 118, 0.3)', borderRadius: '4px', fontSize: '0.75rem', color: '#86efac' }}>
                          {f}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h5 style={{ margin: '0 0 8px 0', color: '#ff1744', fontSize: '0.8rem' }}>DIVERGENT TRAITS</h5>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                      {comparison.dna_similarity.differing_features.map((f, i) => (
                        <span key={i} style={{ padding: '4px 8px', backgroundColor: 'rgba(255, 23, 68, 0.1)', border: '1px solid rgba(255, 23, 68, 0.3)', borderRadius: '4px', fontSize: '0.75rem', color: '#fca5a5' }}>
                          {f}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Tab 5: Risk Factors & ATT&CK */}
          {activeTab === 'risk' && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 250px), 1fr))', gap: '16px' }}>
              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#f8fafc', fontSize: '0.9rem' }}>Explainable Risk Differential</h4>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid #1e293b' }}>
                  <span style={{ color: '#94a3b8' }}>Base Risk Score:</span>
                  <span style={{ fontWeight: 700 }}>{comparison.risk_assessment_diff.base_score} ({comparison.risk_assessment_diff.base_severity.toUpperCase()})</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid #1e293b' }}>
                  <span style={{ color: '#94a3b8' }}>Target Risk Score:</span>
                  <span style={{ fontWeight: 700, color: '#00f0ff' }}>{comparison.risk_assessment_diff.target_score} ({comparison.risk_assessment_diff.target_severity.toUpperCase()})</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0' }}>
                  <span style={{ color: '#94a3b8' }}>Score Shift:</span>
                  <span style={{ fontWeight: 700, color: comparison.risk_assessment_diff.score_delta > 0 ? '#ff1744' : '#00e676' }}>
                    {comparison.risk_assessment_diff.score_delta > 0 ? `+${comparison.risk_assessment_diff.score_delta}` : comparison.risk_assessment_diff.score_delta}
                  </span>
                </div>
              </div>

              <div style={{ backgroundColor: '#0a0f1d', border: '1px solid #1e293b', borderRadius: '8px', padding: '16px' }}>
                <h4 style={{ margin: '0 0 12px 0', color: '#f8fafc', fontSize: '0.9rem' }}>MITRE ATT&CK Mobile Overlap</h4>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid #1e293b' }}>
                  <span style={{ color: '#94a3b8' }}>Shared Techniques:</span>
                  <span style={{ fontWeight: 700 }}>{comparison.mitre_attack_diff.shared_techniques.length}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid #1e293b' }}>
                  <span style={{ color: '#94a3b8' }}>Target Novel Techniques:</span>
                  <span style={{ fontWeight: 700, color: '#ff1744' }}>{comparison.mitre_attack_diff.target_only.length}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

