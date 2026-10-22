import React, { useState, useEffect } from 'react';
import {
  ExplainableRisk,
  InvestigationCampaignsResponse,
  CampaignDetails,
  apiGet,
  apiPost,
  Severity,
} from './contracts';

interface Props {
  investigationId: string;
  token: string;
}

export const RiskCampaignPanel: React.FC<Props> = ({ investigationId, token }) => {
  const [riskData, setRiskData] = useState<ExplainableRisk | null>(null);
  const [campaignData, setCampaignData] = useState<InvestigationCampaignsResponse | null>(null);
  const [selectedCampaign, setSelectedCampaign] = useState<CampaignDetails | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [triggering, setTriggering] = useState<boolean>(false);

  // Override dialog state
  const [showOverrideModal, setShowOverrideModal] = useState<boolean>(false);
  const [overrideScore, setOverrideScore] = useState<number>(50);
  const [overrideSeverity, setOverrideSeverity] = useState<Severity>('medium');
  const [overrideJustification, setOverrideJustification] = useState<string>('');
  const [submittingOverride, setSubmittingOverride] = useState<boolean>(false);

  const fetchData = async () => {
    try {
      setLoading(true);
      setError(null);
      const [risk, campaigns] = await Promise.all([
        apiGet<ExplainableRisk>(`/api/v1/investigations/${investigationId}/risk`, token),
        apiGet<InvestigationCampaignsResponse>(`/api/v1/investigations/${investigationId}/campaigns`, token),
      ]);
      setRiskData(risk);
      setCampaignData(campaigns);
      if (risk) {
        setOverrideScore(risk.risk_score);
        setOverrideSeverity(risk.severity);
      }
    } catch (err: any) {
      setError(err.message || 'Failed to load risk and campaign data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (investigationId && token) {
      fetchData();
    }
  }, [investigationId, token]);

  const handleTriggerCorrelate = async () => {
    try {
      setTriggering(true);
      await apiPost(`/api/v1/investigations/${investigationId}/correlate/trigger`, token, {});
      // Refresh after short delay
      setTimeout(() => {
        fetchData();
        setTriggering(false);
      }, 1500);
    } catch (err: any) {
      setError(err.message || 'Failed to trigger correlation');
      setTriggering(false);
    }
  };

  const handleViewCampaignDetails = async (clusterId: string) => {
    try {
      const details = await apiGet<CampaignDetails>(`/api/v1/campaigns/${clusterId}`, token);
      setSelectedCampaign(details);
    } catch (err: any) {
      alert(`Could not load campaign details: ${err.message}`);
    }
  };

  const handleApplyOverride = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!overrideJustification.trim()) {
      alert('Justification is mandatory for audit trail compliance.');
      return;
    }
    try {
      setSubmittingOverride(true);
      const updated = await apiPost<any, ExplainableRisk>(
        `/api/v1/investigations/${investigationId}/risk/override`,
        token,
        {
          override_score: Number(overrideScore),
          override_severity: overrideSeverity,
          justification: overrideJustification.trim(),
        }
      );
      setRiskData(updated);
      setShowOverrideModal(false);
      setOverrideJustification('');
    } catch (err: any) {
      alert(`Failed to save override: ${err.message}`);
    } finally {
      setSubmittingOverride(false);
    }
  };

  const getSeverityBadgeClass = (sev: string) => {
    switch (sev.toLowerCase()) {
      case 'critical':
        return 'bg-red-950/80 text-red-300 border-red-500/50 shadow-red-950/40';
      case 'high':
        return 'bg-orange-950/80 text-orange-300 border-orange-500/50 shadow-orange-950/40';
      case 'medium':
        return 'bg-amber-950/80 text-amber-300 border-amber-500/50 shadow-amber-950/40';
      case 'low':
        return 'bg-emerald-950/80 text-emerald-300 border-emerald-500/50 shadow-emerald-950/40';
      default:
        return 'bg-slate-800 text-slate-300 border-slate-700 shadow-slate-900/40';
    }
  };

  const getScoreColor = (score: number) => {
    if (score >= 85) return 'text-red-400';
    if (score >= 65) return 'text-orange-400';
    if (score >= 40) return 'text-amber-400';
    if (score >= 20) return 'text-emerald-400';
    return 'text-slate-400';
  };

  if (loading && !riskData) {
    return (
      <div className="flex flex-col items-center justify-center p-12 text-slate-400 space-y-3">
        <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
        <span className="text-sm font-medium tracking-wide">Synthesizing Graph Relations & Explainable Risk...</span>
      </div>
    );
  }

  return (
    <div className="space-y-6 text-slate-200">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 p-5 rounded-xl bg-gradient-to-r from-slate-900 via-slate-850 to-indigo-950/40 border border-slate-800 shadow-lg">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30">
              Phase 09 Intelligence
            </span>
            <span className="text-xs text-slate-400">
              Model Provenance: <code className="text-slate-300 font-mono">{riskData?.model_version || 'risk_engine/v1.0'}</code>
            </span>
          </div>
          <h2 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
            <span>Campaign Correlation & Explainable Risk</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-2xl">
            Deterministic multi-vector risk evaluation citing verifiable evidence IDs, multi-evidence campaign clustering, and exfiltration hypothesis analysis.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setShowOverrideModal(true)}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 hover:border-slate-600 transition flex items-center gap-1.5 shadow"
          >
            <span>Auditable Override</span>
          </button>
          <button
            onClick={handleTriggerCorrelate}
            disabled={triggering}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white transition flex items-center gap-1.5 shadow shadow-indigo-900/30 disabled:opacity-50"
          >
            {triggering ? (
              <>
                <div className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />
                <span>Correlating...</span>
              </>
            ) : (
              <span>Recompute Radar</span>
            )}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-red-950/50 border border-red-800/80 text-red-300 text-sm">
          {error}
        </div>
      )}

      {/* Primary Metric Scorecards */}
      {riskData && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {/* Risk Score Card */}
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md relative overflow-hidden">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider mb-2">Deterministic Risk</div>
            <div className="flex items-baseline gap-2">
              <span className={`text-4xl font-extrabold ${getScoreColor(riskData.risk_score)}`}>
                {riskData.risk_score}
              </span>
              <span className="text-xs text-slate-500 font-mono">/ 100</span>
              <span className={`ml-auto text-xs font-bold uppercase tracking-wider px-2 py-0.5 rounded border shadow-sm ${getSeverityBadgeClass(riskData.severity)}`}>
                {riskData.severity}
              </span>
            </div>
            <div className="w-full bg-slate-800 h-1.5 rounded-full mt-3 overflow-hidden">
              <div
                className={`h-full transition-all duration-500 ${
                  riskData.risk_score >= 85
                    ? 'bg-red-500'
                    : riskData.risk_score >= 65
                    ? 'bg-orange-500'
                    : riskData.risk_score >= 40
                    ? 'bg-amber-500'
                    : 'bg-emerald-500'
                }`}
                style={{ width: `${riskData.risk_score}%` }}
              />
            </div>
            {riskData.analyst_overrides && riskData.analyst_overrides.length > 0 && (
              <div className="mt-2 text-[11px] text-amber-400/90 flex items-center gap-1">
                <span>* Active Analyst Override applied</span>
              </div>
            )}
          </div>

          {/* Completeness Card */}
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider mb-2">Forensic Completeness</div>
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-extrabold text-indigo-300">
                {riskData.completeness_score}%
              </span>
              <span className="text-xs text-slate-400 font-mono">assessed</span>
            </div>
            <div className="w-full bg-slate-800 h-1.5 rounded-full mt-3 overflow-hidden">
              <div
                className="h-full bg-indigo-500 transition-all duration-500"
                style={{ width: `${riskData.completeness_score}%` }}
              />
            </div>
            <p className="mt-2 text-[11px] text-slate-400 leading-tight">
              Runtime dynamic telemetry unobserved (RUNNER_ENABLED=false).
            </p>
          </div>

          {/* Confidence Metric */}
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider mb-2">Confidence Level</div>
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-extrabold text-teal-400">
                {(riskData.confidence * 100).toFixed(0)}%
              </span>
              <span className="text-xs text-slate-400 font-mono">certainty</span>
            </div>
            <div className="mt-3 text-[11px] text-slate-400 space-y-0.5">
              <div>Static Manifest: 100%</div>
              <div>Decompiled Code: 100%</div>
              <div>MITRE Mapping: 100%</div>
            </div>
          </div>

          {/* Campaign Associations */}
          <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 shadow-md">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider mb-2">Correlated Campaigns</div>
            <div className="flex items-baseline gap-2">
              <span className="text-4xl font-extrabold text-sky-400">
                {campaignData?.campaigns_count || 0}
              </span>
              <span className="text-xs text-slate-400 font-mono">clusters</span>
            </div>
            <p className="mt-3 text-[11px] text-slate-400 leading-tight">
              Separates shared infrastructure (C2/Cert) from verified threat actor attribution.
            </p>
          </div>
        </div>
      )}

      {/* Factor Breakdown Cards */}
      {riskData && (
        <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow-md space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
              Explainable Risk Breakdown by Category
            </h3>
            <span className="text-xs text-slate-400 font-mono">
              Sum of factors: {riskData.risk_score} pts
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {riskData.factors.map((f, idx) => (
              <div key={idx} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800/90 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-200">{f.name}</span>
                  <span className="text-xs font-mono font-bold text-indigo-400">
                    {f.points} / {f.max_points} pts
                  </span>
                </div>
                <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-indigo-500 rounded-full"
                    style={{ width: `${(f.points / f.max_points) * 100}%` }}
                  />
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{f.explanation}</p>
                {f.evidence_ids && f.evidence_ids.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    <span className="text-[10px] text-slate-500 font-mono">Citing:</span>
                    {f.evidence_ids.slice(0, 4).map((eid, i) => (
                      <span key={i} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        {eid.length > 12 ? `${eid.substring(0, 8)}...` : eid}
                      </span>
                    ))}
                    {f.evidence_ids.length > 4 && (
                      <span className="text-[10px] text-slate-500 font-mono">+{f.evidence_ids.length - 4} more</span>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Exfiltration Hypothesis Card */}
      {riskData && (
        <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow-md space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200 flex items-center gap-2">
              <span>Data Exfiltration Hypothesis</span>
            </h3>
            <span
              className={`text-xs font-mono uppercase tracking-wider px-2 py-0.5 rounded border ${
                riskData.exfiltration_hypothesis.hypothesis_status === 'confirmed_overlap'
                  ? 'bg-red-950/80 text-red-300 border-red-500/50'
                  : riskData.exfiltration_hypothesis.hypothesis_status === 'potential_overlap'
                  ? 'bg-amber-950/80 text-amber-300 border-amber-500/50'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              {riskData.exfiltration_hypothesis.hypothesis_status.replace(/_/g, ' ')}
            </span>
          </div>

          <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/60 p-3 rounded-lg border border-slate-800/80">
            {riskData.exfiltration_hypothesis.summary}
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-800/70">
              <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block mb-1">
                Sensitive Data Sources
              </span>
              {riskData.exfiltration_hypothesis.sensitive_sources.length > 0 ? (
                <div className="flex flex-wrap gap-1">
                  {riskData.exfiltration_hypothesis.sensitive_sources.map((s, idx) => (
                    <span key={idx} className="px-2 py-0.5 rounded bg-slate-800 text-indigo-300 font-mono text-[11px] border border-slate-700">
                      {s}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="text-slate-500 italic">No sensitive data access observed</span>
              )}
            </div>

            <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-800/70">
              <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider block mb-1">
                Identified Network Sinks
              </span>
              {riskData.exfiltration_hypothesis.network_sinks.length > 0 ? (
                <div className="flex flex-wrap gap-1">
                  {riskData.exfiltration_hypothesis.network_sinks.map((s, idx) => (
                    <span key={idx} className="px-2 py-0.5 rounded bg-slate-800 text-teal-300 font-mono text-[11px] border border-slate-700">
                      {s}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="text-slate-500 italic">No external network sinks identified</span>
              )}
            </div>
          </div>

          {/* Mandatory TLS Limitation Disclosure */}
          <div className="p-3 rounded-lg bg-indigo-950/20 border border-indigo-900/30 text-[11px] text-indigo-300/80 flex items-start gap-2">
            <span className="font-semibold uppercase text-indigo-400">Technical Note:</span>
            <span>
              Network transfers employ TLS encryption. In the absence of an active dynamic MITM proxy (RUNNER_ENABLED=false), payload cleartext cannot be verified. Exfiltration is inferred from temporal and flow correlation between sensitive data access and destination communication.
            </span>
          </div>
        </div>
      )}

      {/* Campaign Clusters Section */}
      <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow-md space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
            Suspected Campaign Clusters ({campaignData?.campaigns.length || 0})
          </h3>
          <span className="text-xs text-slate-400">
            Strict Infrastructure vs Attribution Separation
          </span>
        </div>

        {campaignData && campaignData.campaigns.length > 0 ? (
          <div className="space-y-3">
            {campaignData.campaigns.map((c, idx) => (
              <div
                key={idx}
                className="p-4 rounded-xl bg-slate-950/70 border border-slate-800/90 hover:border-slate-700 transition flex flex-col md:flex-row md:items-center justify-between gap-4"
              >
                <div className="space-y-1.5 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold text-white">{c.name}</span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 uppercase">
                      {c.cluster_type.replace(/_/g, ' ')}
                    </span>
                    <span className="text-xs text-slate-400">
                      Confidence: <strong className="text-slate-200 font-mono">{(c.confidence * 100).toFixed(0)}%</strong>
                    </span>
                  </div>

                  <div className="text-xs text-slate-400 flex flex-wrap items-center gap-3">
                    <span>
                      Attributed Actor:{' '}
                      <strong className="text-amber-300">{c.actor_name || c.threat_actor}</strong>
                    </span>
                    <span>•</span>
                    <span>
                      Role: <strong className="text-slate-200 font-mono">{c.membership_role}</strong>
                    </span>
                    <span>•</span>
                    <span>
                      Cluster Members: <strong className="text-slate-200">{c.member_count} APKs</strong>
                    </span>
                  </div>

                  {/* Shared Infra Preview */}
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {c.shared_infrastructure.domains.slice(0, 3).map((d, i) => (
                      <span key={i} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-teal-300 border border-slate-700">
                        {d}
                      </span>
                    ))}
                    {c.shared_infrastructure.ips.slice(0, 2).map((ip, i) => (
                      <span key={i} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                        {ip}
                      </span>
                    ))}
                  </div>
                </div>

                <div>
                  <button
                    onClick={() => handleViewCampaignDetails(c.cluster_id)}
                    className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-indigo-300 border border-slate-700 transition"
                  >
                    View Campaign Graph &rarr;
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-8 text-center text-slate-400 text-xs rounded-lg bg-slate-950/40 border border-slate-800/60">
            No active campaign cluster links identified for this investigation. Click &ldquo;Recompute Radar&rdquo; to execute multi-evidence graph correlation.
          </div>
        )}
      </div>

      {/* Analyst Overrides Audit History */}
      {riskData && riskData.analyst_overrides && riskData.analyst_overrides.length > 0 && (
        <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow-md space-y-3">
          <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
            Auditable Analyst Overrides History ({riskData.analyst_overrides.length})
          </h3>
          <div className="space-y-2">
            {riskData.analyst_overrides.map((ov, idx) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-200">
                    Analyst <code className="text-slate-400">{ov.analyst_id}</code>: Adjusted score from {ov.previous_score} ({ov.previous_severity}) to{' '}
                    <strong className="text-amber-400">{ov.override_score} ({ov.override_severity})</strong>
                  </span>
                  <span className="text-[10px] text-slate-500 font-mono">{ov.timestamp}</span>
                </div>
                <div className="text-slate-400 italic">&ldquo;{ov.justification}&rdquo;</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Campaign Details Modal */}
      {selectedCampaign && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-3xl max-h-[85vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="p-5 border-b border-slate-800 flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <span>{selectedCampaign.cluster_name}</span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 uppercase">
                    {selectedCampaign.cluster_type}
                  </span>
                </h3>
                <p className="text-xs text-slate-400">
                  Cluster ID: <code className="text-slate-300 font-mono">{selectedCampaign.cluster_id}</code>
                </p>
              </div>
              <button
                onClick={() => setSelectedCampaign(null)}
                className="text-slate-400 hover:text-white text-lg font-bold px-2"
              >
                &times;
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5 text-xs text-slate-300">
              {/* Attribution info */}
              <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800 grid grid-cols-2 md:grid-cols-4 gap-3">
                <div>
                  <div className="text-slate-400 text-[10px] uppercase font-semibold">Threat Actor</div>
                  <div className="font-bold text-amber-300 mt-0.5">{selectedCampaign.actor_name}</div>
                </div>
                <div>
                  <div className="text-slate-400 text-[10px] uppercase font-semibold">Confidence</div>
                  <div className="font-bold text-teal-400 mt-0.5">{(selectedCampaign.confidence * 100).toFixed(0)}%</div>
                </div>
                <div>
                  <div className="text-slate-400 text-[10px] uppercase font-semibold">Total Members</div>
                  <div className="font-bold text-white mt-0.5">{selectedCampaign.member_count} APKs</div>
                </div>
                <div>
                  <div className="text-slate-400 text-[10px] uppercase font-semibold">Created</div>
                  <div className="font-mono text-slate-400 text-[10px] mt-0.5">{selectedCampaign.created_at.substring(0, 10)}</div>
                </div>
              </div>

              {/* Shared Infrastructure */}
              <div className="space-y-2">
                <h4 className="font-bold uppercase tracking-wider text-slate-200">Shared Infrastructure Indicators</h4>
                <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-800 space-y-2">
                  <div>
                    <span className="text-[10px] text-slate-400 font-semibold block mb-1">C2 Domains:</span>
                    <div className="flex flex-wrap gap-1">
                      {selectedCampaign.shared_infrastructure.domains.map((d, i) => (
                        <span key={i} className="px-2 py-0.5 rounded bg-slate-800 text-teal-300 font-mono text-[11px] border border-slate-700">
                          {d}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div>
                    <span className="text-[10px] text-slate-400 font-semibold block mb-1">C2 IP Addresses:</span>
                    <div className="flex flex-wrap gap-1">
                      {selectedCampaign.shared_infrastructure.ips.map((ip, i) => (
                        <span key={i} className="px-2 py-0.5 rounded bg-slate-800 text-sky-300 font-mono text-[11px] border border-slate-700">
                          {ip}
                        </span>
                      ))}
                    </div>
                  </div>
                  {selectedCampaign.shared_infrastructure.certificates.length > 0 && (
                    <div>
                      <span className="text-[10px] text-slate-400 font-semibold block mb-1">Signer Certificates:</span>
                      <div className="flex flex-wrap gap-1">
                        {selectedCampaign.shared_infrastructure.certificates.map((c, i) => (
                          <span key={i} className="px-2 py-0.5 rounded bg-slate-800 text-purple-300 font-mono text-[11px] border border-slate-700">
                            {c}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Member Investigations */}
              <div className="space-y-2">
                <h4 className="font-bold uppercase tracking-wider text-slate-200">Correlated Member Investigations</h4>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950 text-slate-400 uppercase text-[10px]">
                      <tr>
                        <th className="p-2.5">Package Name</th>
                        <th className="p-2.5">SHA256</th>
                        <th className="p-2.5">Role</th>
                        <th className="p-2.5">Correlation</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800 bg-slate-950/40">
                      {selectedCampaign.members.map((m, i) => (
                        <tr key={i} className="hover:bg-slate-800/30">
                          <td className="p-2.5 font-semibold text-slate-200">{m.package_name}</td>
                          <td className="p-2.5 font-mono text-[10px] text-slate-400">{m.sample_sha256.substring(0, 16)}...</td>
                          <td className="p-2.5">
                            <span className="px-1.5 py-0.5 rounded bg-slate-800 font-mono text-[10px] text-indigo-300 border border-slate-700">
                              {m.role}
                            </span>
                          </td>
                          <td className="p-2.5 font-mono text-teal-400">
                            {(m.correlation_score * 100).toFixed(0)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="p-4 border-t border-slate-800 flex justify-end">
              <button
                onClick={() => setSelectedCampaign(null)}
                className="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Analyst Override Modal */}
      {showOverrideModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <form
            onSubmit={handleApplyOverride}
            className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-md overflow-hidden shadow-2xl"
          >
            <div className="p-5 border-b border-slate-800 flex items-center justify-between">
              <h3 className="text-base font-bold text-white">Auditable Analyst Risk Override</h3>
              <button
                type="button"
                onClick={() => setShowOverrideModal(false)}
                className="text-slate-400 hover:text-white text-lg font-bold px-2"
              >
                &times;
              </button>
            </div>

            <div className="p-5 space-y-4 text-xs text-slate-300">
              <p className="text-slate-400">
                Analyst overrides modify the final severity and score for legal/compliance reporting while preserving the algorithmic baseline and audit trail.
              </p>

              <div>
                <label className="block text-slate-400 font-semibold mb-1">Override Score (0–100)</label>
                <input
                  type="number"
                  min="0"
                  max="100"
                  value={overrideScore}
                  onChange={(e) => setOverrideScore(Math.min(100, Math.max(0, parseInt(e.target.value) || 0)))}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="block text-slate-400 font-semibold mb-1">Override Severity Tier</label>
                <select
                  value={overrideSeverity}
                  onChange={(e) => setOverrideSeverity(e.target.value as Severity)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white focus:outline-none focus:border-indigo-500"
                >
                  <option value="info">Info</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 font-semibold mb-1">
                  Justification <span className="text-red-400">*</span>
                </label>
                <textarea
                  required
                  rows={3}
                  value={overrideJustification}
                  onChange={(e) => setOverrideJustification(e.target.value)}
                  placeholder="Explain forensic justification, external evidence, or mitigation factors..."
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white focus:outline-none focus:border-indigo-500 text-xs"
                />
              </div>
            </div>

            <div className="p-4 border-t border-slate-800 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowOverrideModal(false)}
                className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submittingOverride || !overrideJustification.trim()}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold disabled:opacity-50"
              >
                {submittingOverride ? 'Saving...' : 'Apply & Audit Override'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

