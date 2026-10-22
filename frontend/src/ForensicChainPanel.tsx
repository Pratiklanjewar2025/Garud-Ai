import React, { useState, useEffect } from 'react';
import {
  CustodyChain,
  DifferentialRun,
  CoverageMatrix,
  ReplayManifest,
  VerifyExportResult,
  apiGet,
  apiPost,
} from './contracts';

interface Props {
  investigationId: string;
  token: string;
}

type SubTab = 'custody' | 'differential' | 'coverage';

export const ForensicChainPanel: React.FC<Props> = ({ investigationId, token }) => {
  const [subTab, setSubTab] = useState<SubTab>('custody');
  const [custodyData, setCustodyData] = useState<CustodyChain | null>(null);
  const [diffData, setDiffData] = useState<DifferentialRun | null>(null);
  const [coverageData, setCoverageData] = useState<CoverageMatrix | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Replay modal state
  const [showReplayModal, setShowReplayModal] = useState<boolean>(false);
  const [emulatorImage, setEmulatorImage] = useState<string>('android-30-google-apis-x86_64');
  const [analysisProfile, setAnalysisProfile] = useState<string>('deep_interaction_v1');
  const [seed, setSeed] = useState<number>(42);
  const [submittingReplay, setSubmittingReplay] = useState<boolean>(false);
  const [replaySuccess, setReplaySuccess] = useState<string | null>(null);

  // Export verify state
  const [verifyingExport, setVerifyingExport] = useState<boolean>(false);
  const [verifyResult, setVerifyResult] = useState<VerifyExportResult | null>(null);

  const fetchAll = async () => {
    try {
      setLoading(true);
      setError(null);
      const [custody, diff, coverage] = await Promise.all([
        apiGet<CustodyChain>(`/api/v1/investigations/${investigationId}/custody`, token),
        apiGet<DifferentialRun>(`/api/v1/investigations/${investigationId}/differential`, token),
        apiGet<CoverageMatrix>(`/api/v1/investigations/${investigationId}/coverage`, token),
      ]);
      setCustodyData(custody);
      setDiffData(diff);
      setCoverageData(coverage);
    } catch (err: any) {
      setError(err.message || 'Failed to load forensic chain and coverage data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (investigationId && token) {
      fetchAll();
    }
  }, [investigationId, token]);

  const handleTriggerReplay = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setSubmittingReplay(true);
      const manifest = await apiPost<any, ReplayManifest>(
        `/api/v1/investigations/${investigationId}/replay-request`,
        token,
        {
          emulator_image: emulatorImage,
          analysis_profile: analysisProfile,
          seed: Number(seed),
          actions: [],
          report_generation_inputs: { ruleset_version: 'ruleset-2026.10' },
        }
      );
      setReplaySuccess(`Replay manifest queued with ID: ${manifest.manifest_id.slice(0, 8)}... (Task: ${manifest.task_id || 'dispatched'})`);
      setShowReplayModal(false);
      fetchAll();
    } catch (err: any) {
      alert(`Replay request failed: ${err.message}`);
    } finally {
      setSubmittingReplay(false);
    }
  };

  const handleSimulateExportVerification = async () => {
    try {
      setVerifyingExport(true);
      // Verify current custody artifacts as export manifest
      const res = await apiPost<any, VerifyExportResult>(
        `/api/v1/investigations/${investigationId}/custody/verify-export`,
        token,
        {
          manifest_version: '1.0.0',
          investigation_id: investigationId,
          sample_sha256: custodyData?.sample_sha256 || '0'.repeat(64),
          artifacts: custodyData?.custody_events.filter(e => e.artifact_id).map(e => ({
            relative_path: `artifacts/${e.artifact_kind || 'file'}.bin`,
            sha256: e.after_hash,
            byte_length: 1024,
          })) || [],
          manifest_digest: 'computed',
        }
      );
      setVerifyResult(res);
    } catch (err: any) {
      alert(`Export verification failed: ${err.message}`);
    } finally {
      setVerifyingExport(false);
    }
  };

  if (loading && !custodyData) {
    return (
      <div className="flex flex-col items-center justify-center p-12 text-slate-400 space-y-3">
        <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
        <span className="text-sm font-medium tracking-wide">Validating Cryptographic Custody Chain & Coverage...</span>
      </div>
    );
  }

  return (
    <div className="space-y-6 text-slate-200">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 p-5 rounded-xl bg-gradient-to-r from-slate-900 via-slate-850 to-indigo-950/40 border border-slate-800 shadow-lg">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
              Phase 10 Integrity
            </span>
            <span className="text-xs text-slate-400 font-mono">
              Custody Chain: <strong className={custodyData?.chain_status === 'verified' ? 'text-emerald-400' : 'text-red-400'}>{custodyData?.chain_status?.toUpperCase() || 'UNVERIFIED'}</strong>
            </span>
          </div>
          <h2 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
            <span>Forensic Chain, Differential Runs & Blind Spots</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-2xl">
            Append-only cryptographic evidence chain, comparative profile runs with contextual evasion detection, and explicit denominator coverage matrix.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setShowReplayModal(true)}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white transition flex items-center gap-1.5 shadow shadow-indigo-900/30"
          >
            <span>Request Evidence Replay</span>
          </button>
          <button
            onClick={handleSimulateExportVerification}
            disabled={verifyingExport}
            className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
          >
            {verifyingExport ? 'Verifying...' : 'Verify Export Package'}
          </button>
        </div>
      </div>

      {replaySuccess && (
        <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-800/80 text-emerald-300 text-xs">
          {replaySuccess}
        </div>
      )}

      {error && (
        <div className="p-4 rounded-lg bg-red-950/50 border border-red-800/80 text-red-300 text-sm">
          {error}
        </div>
      )}

      {/* Sub-tab Navigation */}
      <div className="flex border-b border-slate-800 space-x-2">
        <button
          onClick={() => setSubTab('custody')}
          className={`px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition ${
            subTab === 'custody'
              ? 'border-indigo-500 text-indigo-400 bg-slate-900/40'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Custody Chain ({custodyData?.custody_events.length || 0} events)
        </button>
        <button
          onClick={() => setSubTab('differential')}
          className={`px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition ${
            subTab === 'differential'
              ? 'border-indigo-500 text-indigo-400 bg-slate-900/40'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Differential Analysis ({diffData?.differences.length || 0} differences)
        </button>
        <button
          onClick={() => setSubTab('coverage')}
          className={`px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition ${
            subTab === 'coverage'
              ? 'border-indigo-500 text-indigo-400 bg-slate-900/40'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Coverage Matrix ({coverageData?.coverage_percentage || 0}%)
        </button>
      </div>

      {/* SUBTAB 1: CUSTODY CHAIN */}
      {subTab === 'custody' && custodyData && (
        <div className="space-y-5">
          {/* Top Custody Scorecards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 shadow">
              <div className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1">Chain Status</div>
              <div className="flex items-center gap-2">
                <span className={`text-2xl font-extrabold ${custodyData.chain_status === 'verified' ? 'text-emerald-400' : 'text-red-400'}`}>
                  {custodyData.chain_status.toUpperCase()}
                </span>
                <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                  SHA-256 Chained
                </span>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 shadow">
              <div className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1">Verified Events</div>
              <div className="text-2xl font-extrabold text-indigo-300">
                {custodyData.verified_events_count}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 shadow">
              <div className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1">Tampered Events</div>
              <div className={`text-2xl font-extrabold ${custodyData.tampered_events_count === 0 ? 'text-slate-400' : 'text-red-400'}`}>
                {custodyData.tampered_events_count}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 shadow">
              <div className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1">Sample SHA-256</div>
              <div className="text-xs font-mono text-slate-300 truncate">
                {custodyData.sample_sha256}
              </div>
            </div>
          </div>

          {/* Export Verification Result Box if run */}
          {verifyResult && (
            <div className={`p-4 rounded-xl border ${verifyResult.valid ? 'bg-emerald-950/40 border-emerald-800' : 'bg-red-950/40 border-red-800'} space-y-2`}>
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider">
                  Export Package Verification Result
                </span>
                <span className={`text-xs font-bold px-2 py-0.5 rounded ${verifyResult.valid ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}`}>
                  {verifyResult.valid ? 'VERIFIED CRYPTOGRAPHICALLY SAFE' : 'ARTIFACT TAMPERING DETECTED'}
                </span>
              </div>
              <p className="text-xs text-slate-300">
                Verified {verifyResult.verified_files_count} of {verifyResult.total_files_count || verifyResult.verified_files_count} artifact(s).
              </p>
              {verifyResult.tampered_files && verifyResult.tampered_files.length > 0 && (
                <div className="mt-2 text-xs text-red-300 space-y-1">
                  <strong>Tampered Artifacts:</strong>
                  {verifyResult.tampered_files.map((t, idx) => (
                    <div key={idx} className="font-mono bg-red-950/70 p-2 rounded border border-red-800">
                      File: {t.path} — Reason: {t.reason}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Append-Only Timeline */}
          <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow space-y-4">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
              Append-Only Custody Chain Log
            </h3>
            <div className="space-y-3">
              {custodyData.custody_events.map((ev, idx) => (
                <div key={idx} className="p-3.5 rounded-lg bg-slate-950/70 border border-slate-800/80 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white px-2 py-0.5 rounded bg-slate-800 border border-slate-700">
                        {ev.action}
                      </span>
                      <span className="text-slate-400 font-mono text-[11px]">
                        {new Date(ev.occurred_at).toLocaleString()}
                      </span>
                      <span className={`text-[10px] font-bold px-1.5 py-0.2 rounded ${ev.signature_valid ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}`}>
                        {ev.signature_valid ? 'CHAIN VALID' : 'TAMPERED'}
                      </span>
                    </div>
                    <div className="text-slate-400 text-[11px] space-x-2">
                      <span>Actor: <code className="text-slate-300 font-mono">{ev.actor_id.slice(0, 8)}</code></span>
                      {ev.artifact_kind && <span>Kind: <strong className="text-slate-300">{ev.artifact_kind}</strong></span>}
                      {ev.after_hash && <span>SHA: <code className="text-slate-300 font-mono">{ev.after_hash.slice(0, 12)}...</code></span>}
                    </div>
                  </div>

                  <div className="text-right text-[11px] font-mono text-slate-500 space-y-0.5">
                    <div>Digest: <span className="text-indigo-300">{ev.event_digest.slice(0, 16)}...</span></div>
                    <div>Prev: <span className="text-slate-400">{ev.previous_event_digest ? `${ev.previous_event_digest.slice(0, 16)}...` : 'GENESIS'}</span></div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* SUBTAB 2: DIFFERENTIAL RUNS */}
      {subTab === 'differential' && diffData && (
        <div className="space-y-5">
          {/* Evasion Assessment Strip */}
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 shadow flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <span className="text-[11px] font-medium text-slate-400 uppercase tracking-wider">
                Evasion & Untriggered Behavior Classification (USP7)
              </span>
              <div className="flex items-center gap-4 text-xs">
                <span>Suspected Evasion: <strong className="text-amber-400 font-bold">{diffData.evasion_assessment.suspected_evasion_count}</strong></span>
                <span>Untriggered Behavior: <strong className="text-sky-400 font-bold">{diffData.evasion_assessment.untriggered_behavior_count}</strong></span>
                <span>Confirmed Anti-Emulation: <strong className="text-slate-300 font-bold">{diffData.evasion_assessment.confirmed_anti_emulation ? 'YES' : 'NO'}</strong></span>
              </div>
            </div>

            <span className="text-xs font-mono px-2 py-1 rounded bg-slate-800 text-slate-300 border border-slate-700">
              Profile: {diffData.comparison_profile}
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-indigo-950/30 border border-indigo-800/50 text-xs text-indigo-200">
            <strong>Environmental Context:</strong> {diffData.evasion_assessment.summary}
          </div>

          {/* Normalized Differences Table */}
          <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow space-y-4">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
              Normalized Profile Differences
            </h3>
            <div className="space-y-2.5">
              {diffData.differences.map((d, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 flex flex-col md:flex-row md:items-center justify-between gap-2 text-xs">
                  <div className="space-y-1 max-w-xl">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white uppercase text-[10px] px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700">
                        {d.category}
                      </span>
                      <strong className="text-slate-200">{d.item}</strong>
                    </div>
                    <p className="text-[11px] text-slate-400">{d.contextual_evidence}</p>
                  </div>

                  <div className="flex items-center gap-3">
                    <span className="text-[11px] font-mono text-slate-400">
                      Run A: {d.present_in_a ? 'Yes' : 'No'} | Run B: {d.present_in_b ? 'Yes' : 'No'}
                    </span>
                    <span
                      className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded border ${
                        d.significance === 'suspected_evasion'
                          ? 'bg-amber-950/80 text-amber-300 border-amber-500/50'
                          : d.significance === 'environmental_limitation'
                          ? 'bg-slate-800 text-slate-300 border-slate-700'
                          : d.significance === 'untriggered_behavior'
                          ? 'bg-sky-950/80 text-sky-300 border-sky-500/50'
                          : 'bg-emerald-950/80 text-emerald-300 border-emerald-500/50'
                      }`}
                    >
                      {d.significance.replace(/_/g, ' ')}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* SUBTAB 3: COVERAGE MATRIX */}
      {subTab === 'coverage' && coverageData && (
        <div className="space-y-5">
          {/* Top Coverage Metric Card */}
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 shadow space-y-3">
            <div className="flex items-baseline justify-between">
              <div>
                <div className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1">
                  Forensic Investigation Coverage (USP8)
                </div>
                <div className="flex items-baseline gap-2">
                  <span className="text-4xl font-extrabold text-indigo-400">
                    {coverageData.coverage_percentage}%
                  </span>
                  <span className="text-xs text-slate-400 font-mono">assessed</span>
                </div>
              </div>

              <div className="text-right text-xs text-slate-400 max-w-md">
                <strong>Denominator Principle:</strong> Unsupported and unobserved subsystems are explicitly counted in the denominator to avoid false confidence.
              </div>
            </div>

            <div className="p-2.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300">
              {coverageData.denominator_definition}
            </div>
          </div>

          {/* 5 Subsystem Radar Cards */}
          <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
            {Object.entries(coverageData.metrics).map(([key, metric]) => (
              <div key={key} className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-2">
                <div className="text-[10px] font-bold text-slate-400 uppercase tracking-wider truncate">
                  {key.replace(/_/g, ' ')}
                </div>
                <div className="flex items-baseline justify-between">
                  <span className="text-xl font-bold text-white">
                    {metric.percentage}%
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">
                    {metric.succeeded}/{metric.attempted + metric.unsupported}
                  </span>
                </div>
                <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-indigo-500 rounded-full"
                    style={{ width: `${metric.percentage}%` }}
                  />
                </div>
                <div className="text-[10px] text-slate-500">
                  {metric.unsupported > 0 ? `${metric.unsupported} unsupported` : 'Fully assessed'}
                </div>
              </div>
            ))}
          </div>

          {/* Failed Stages Warning Card (Failed is NEVER clean!) */}
          {coverageData.failed_stages && coverageData.failed_stages.length > 0 && (
            <div className="p-4 rounded-xl bg-red-950/40 border border-red-800 space-y-2">
              <div className="flex items-center gap-2 text-red-300 text-xs font-bold uppercase tracking-wider">
                <span>Failed Stages Detected — Failed Analysis Is Not Clean</span>
              </div>
              <p className="text-xs text-slate-300">
                The following stages failed during execution. Under GARUD-AI safety principles, an aborted or failed check represents an unassessed blind spot and is never treated as evidence of safety.
              </p>
              <div className="space-y-1">
                {coverageData.failed_stages.map((st, i) => (
                  <div key={i} className="text-xs font-mono bg-red-950/70 p-2 rounded border border-red-800 text-red-200">
                    Stage: {st.stage} — Reason: {st.reason} ({st.safety_verdict})
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recommended Next Authorized Checks */}
          <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 shadow space-y-4">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-200">
              Ranked Recommended Next Authorized Tests
            </h3>
            <div className="space-y-3">
              {coverageData.next_recommended_checks.map((rec) => (
                <div key={rec.rank} className="p-3.5 rounded-lg bg-slate-950/70 border border-slate-800/80 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="w-5 h-5 rounded-full bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 font-bold flex items-center justify-center text-[10px]">
                        {rec.rank}
                      </span>
                      <strong className="text-white text-xs">{rec.title}</strong>
                      <span className="text-[10px] font-bold px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        Gain: {rec.expected_evidence_gain.toUpperCase()}
                      </span>
                      <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-indigo-950/80 text-indigo-300 border border-indigo-800/50">
                        {rec.safety_tier}
                      </span>
                    </div>
                    <p className="text-slate-400 text-[11px] leading-relaxed">{rec.description}</p>
                    <div className="text-[10px] text-slate-500">
                      Prerequisites: {rec.prerequisites.join(' · ')}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* REPLAY REQUEST MODAL */}
      {showReplayModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl bg-slate-900 border border-slate-800 shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold uppercase tracking-wider text-white">
                Request Evidence Replay
              </h3>
              <button
                type="button"
                onClick={() => setShowReplayModal(false)}
                className="text-slate-400 hover:text-white text-xs"
              >
                Close
              </button>
            </div>

            <form onSubmit={handleTriggerReplay} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 font-semibold mb-1">Emulator Image</label>
                <input
                  type="text"
                  value={emulatorImage}
                  onChange={(e) => setEmulatorImage(e.target.value)}
                  className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-white font-mono text-xs"
                />
              </div>

              <div>
                <label className="block text-slate-400 font-semibold mb-1">Analysis Profile</label>
                <input
                  type="text"
                  value={analysisProfile}
                  onChange={(e) => setAnalysisProfile(e.target.value)}
                  className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-white font-mono text-xs"
                />
              </div>

              <div>
                <label className="block text-slate-400 font-semibold mb-1">Deterministic Seed</label>
                <input
                  type="number"
                  value={seed}
                  onChange={(e) => setSeed(Number(e.target.value))}
                  className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 text-white font-mono text-xs"
                />
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowReplayModal(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submittingReplay}
                  className="px-4 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-semibold disabled:opacity-50"
                >
                  {submittingReplay ? 'Queuing Replay...' : 'Dispatch Replay'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
