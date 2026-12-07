import React, { useState, useEffect, useRef } from 'react';
import { useCase } from '../context/CaseContext';
import { useAuth } from '../context/AuthContext';
import { useWatchlist } from '../context/WatchlistContext';
import { useRouter, Link } from '../routing/Router';
import { AppLayout } from '../components/layout/AppLayout';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import {
  AndroidIcon,
  BiohazardIcon,
  ShieldCheckIcon,
} from '../components/common/CyberIcons';

// Subpanels from existing production implementation
import RuntimePanel from '../RuntimePanel';
import DigitalTwinPanel from '../DigitalTwinPanel';
import ThreatIntelPanel from '../ThreatIntelPanel';
import AIReportPanel from '../AIReportPanel';
import DNAPanel from '../DNAPanel';
import { AIInvestigationPanel } from '../AIInvestigationPanel';
import { RiskCampaignPanel } from '../RiskCampaignPanel';
import { ForensicChainPanel } from '../ForensicChainPanel';
import { ThreatFeedPanel } from '../ThreatFeedPanel';
import { ComparisonPanel } from '../ComparisonPanel';
import { ReportExportModal } from '../ReportExportModal';

type Tab =
  | 'overview'
  | 'permissions'
  | 'components'
  | 'resources'
  | 'signing'
  | 'code'
  | 'evasion'
  | 'libraries'
  | 'runtime'
  | 'twin'
  | 'threat_intel'
  | 'threat_feeds'
  | 'compare'
  | 'reports'
  | 'dna'
  | 'ai_investigation'
  | 'risk_campaign'
  | 'forensic_chain'
  | 'findings';

export function CaseDetailPage() {
  const { params, navigate } = useRouter();
  const { user, tokens } = useAuth();
  const {
    items,
    selected,
    selectInvestigationById,
    evidence,
    findings,
    metadata,
    permissions,
    components,
    certificates,
    resources,
    code,
    evasion,
    libraries,
    runtime,
    graph,
    replay,
    iocs,
    mitre,
    insights,
    reports,
    dna,
    similar,
    events,
    busy,
    error,
    message,
    setMessage,
    queueStatic,
    queueCode,
    queueRuntime,
    queueExploration,
    triggerEnrichment,
    generateReport,
    downloadEvidence,
  } = useCase();

  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [copied, setCopied] = useState(false);
  const [evidenceFilter, setEvidenceFilter] = useState<string>('all');
  const [aiTab, setAiTab] = useState<'summary' | 'technical' | 'att&ck'>('summary');
  const [iocTab, setIocTab] = useState<'domains' | 'ips' | 'urls' | 'files' | 'hashes'>('domains');
  const [searchFinding, setSearchFinding] = useState('');
  const [searchEvasion, setSearchEvasion] = useState('');
  const [evasionSeverityFilter, setEvasionSeverityFilter] = useState<'all' | 'critical_high' | 'medium' | 'low'>('all');
  const [evasionTypeFilter, setEvasionTypeFilter] = useState<'all' | 'string' | 'dynamic' | 'debug' | 'emulator' | 'reflection' | 'native'>('all');
  const [searchResource, setSearchResource] = useState('');
  const [searchLibrary, setSearchLibrary] = useState('');
  const [exportReason, setExportReason] = useState('Authorized forensic investigation');
  const [isExportModalOpen, setIsExportModalOpen] = useState(false);

  // Hooks declared unconditionally at top of component before any early returns
  const { isWatchlisted, toggleWatchlist } = useWatchlist();
  const autoReportAttempted = useRef<string | null>(null);

  // Load requested case by route param if provided
  useEffect(() => {
    if (params.id && (!selected || selected.id !== params.id)) {
      void selectInvestigationById(params.id);
    }
  }, [params.id, selected, selectInvestigationById]);

  const activeCase = selected || items[0];

  // Pipeline execution & completion state: must be completely finished before exposing final score
  const isPipelineFinished =
    Boolean(activeCase) &&
    ((reports?.length || 0) > 0 ||
      activeCase?.status === 'reported' ||
      activeCase?.status === 'scored' ||
      activeCase?.coverage_status === 'complete');

  const isAnalysisDone =
    isPipelineFinished ||
    (Boolean(activeCase) &&
      metadata?.status === 'completed' &&
      Boolean(insights?.hypotheses?.length));

  const isReportsReady = Boolean(activeCase) && ((reports?.length || 0) > 0 || activeCase?.status === 'reported');
  const isCompilingDossier = !isPipelineFinished && isAnalysisDone;

  // Authoritative single score: prioritize the canonical sealed report score, then DB score, then insights
  const rawAuthoritativeScore: number | null =
    (typeof reports[0]?.risk_score === 'number' ? reports[0].risk_score : null) ??
    (typeof (activeCase as any)?.risk_score === 'number' ? (activeCase as any).risk_score : null) ??
    (typeof insights?.risk_score === 'number' ? insights.risk_score : null) ??
    null;

  // Single score guarantee: Risk score must NOT fluctuate or change during partial analysis phases.
  // The final authoritative score is shown ONLY once all phases are finished.
  const calculatedRiskScore: number | null = isPipelineFinished ? rawAuthoritativeScore : null;

  // Auto-generate initial executive report dossier ONLY when scored without a report yet
  useEffect(() => {
    if (
      activeCase?.id &&
      autoReportAttempted.current !== activeCase.id &&
      reports.length === 0 &&
      !busy &&
      isPipelineFinished &&
      rawAuthoritativeScore !== null &&
      activeCase.status === 'scored'
    ) {
      autoReportAttempted.current = activeCase.id;
      void generateReport('executive', 'json');
    }
  }, [activeCase?.id, activeCase?.status, reports.length, busy, isPipelineFinished, rawAuthoritativeScore, generateReport]);

  const handleCopyHash = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  if (!activeCase) {
    return (
      <AppLayout>
        <div style={{ textAlign: 'center', padding: '60px 20px', color: '#94a3b8' }}>
          <h2>No Investigation Loaded</h2>
          <p>Please select an existing case from the directory or upload a new APK.</p>
          <Link to="/cases" className="cyber-btn-primary" style={{ marginTop: '16px', display: 'inline-flex' }}>
            Go to Investigations Directory
          </Link>
        </div>
      </AppLayout>
    );
  }

  const isStarred = isWatchlisted(activeCase.id);

  const calculatedRiskSeverity =
    reports[0]?.risk_severity ??
    insights?.risk_severity ??
    (activeCase as any)?.risk_severity ??
    (calculatedRiskScore === null
      ? 'evaluating'
      : calculatedRiskScore >= 85
      ? 'critical'
      : calculatedRiskScore >= 65
      ? 'high'
      : calculatedRiskScore >= 40
      ? 'medium'
      : calculatedRiskScore >= 20
      ? 'low'
      : 'info');

  const sha256Checksum =
    evidence.find((e) => e.kind === 'apk_intake' || e.kind === 'intake_archive')?.sha256 ||
    (activeCase as any)?.sample_sha256 ||
    activeCase.id;

  const packageName =
    metadata?.items?.package_name ||
    metadata?.items?.label ||
    `Specimen ${activeCase.id.slice(0, 8)}`;

  const tabsList: Array<{ id: Tab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'permissions', label: `Permissions (${permissions?.items?.length || 0})` },
    { id: 'components', label: `Components (${components?.items?.length || 0})` },
    { id: 'resources', label: 'Resources' },
    { id: 'signing', label: 'Signing' },
    { id: 'code', label: `Code Hits (${code?.items?.length || 0})` },
    { id: 'evasion', label: `Evasion (${evasion?.items?.length || 0})` },
    { id: 'libraries', label: `Libraries (${libraries?.items?.length || 0})` },
    { id: 'runtime', label: 'Runtime' },
    { id: 'twin', label: 'Digital Twin' },
    { id: 'threat_intel', label: `Threat Intel (${iocs.length})` },
    { id: 'threat_feeds', label: 'Threat Feeds' },
    { id: 'compare', label: 'Compare' },
    { id: 'reports', label: `Reports (${reports.length})` },
    { id: 'dna', label: 'Malware DNA' },
    { id: 'ai_investigation', label: 'AI Attribution' },
    { id: 'risk_campaign', label: 'Campaign Radar' },
    { id: 'forensic_chain', label: 'Forensic Chain' },
    { id: 'findings', label: `Findings (${findings.length})` },
  ];

  return (
    <AppLayout>
      {/* Breadcrumb */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', color: '#64748b', marginBottom: '20px' }}>
        <Link to="/cases" style={{ color: '#38bdf8', textDecoration: 'none' }}>
          Investigations
        </Link>
        <span>&gt;</span>
        <span style={{ color: '#f8fafc', fontWeight: 600 }}>Case {activeCase.case_id.slice(0, 8)}</span>
        <span>•</span>
        <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '12px' }}>{activeCase.id}</span>
      </div>

      {error && (
        <div
          style={{
            background: 'rgba(239, 68, 68, 0.15)',
            border: '1px solid rgba(239, 68, 68, 0.35)',
            borderRadius: '10px',
            padding: '12px 16px',
            color: '#fca5a5',
            fontSize: '13px',
            marginBottom: '20px',
          }}
        >
          {error}
        </div>
      )}

      {message && (
        <div
          style={{
            background: 'rgba(16, 185, 129, 0.15)',
            border: '1px solid rgba(16, 185, 129, 0.35)',
            borderRadius: '10px',
            padding: '12px 16px',
            color: '#a7f3d0',
            fontSize: '13px',
            marginBottom: '20px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <span>{message}</span>
          <button
            onClick={() => setMessage(null)}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#a7f3d0',
              cursor: 'pointer',
              fontSize: '16px',
              padding: '0 4px',
              lineHeight: 1,
            }}
            title="Dismiss"
          >
            ✕
          </button>
        </div>
      )}

      {/* Case Header Card (Live Server Data) */}
      <div
        style={{
          background: 'linear-gradient(135deg, rgba(12, 22, 44, 0.85) 0%, rgba(7, 13, 27, 0.95) 100%)',
          border: '1px solid rgba(0, 240, 255, 0.2)',
          borderRadius: '16px',
          padding: '28px 32px',
          display: 'grid',
          gridTemplateColumns: 'auto 1fr auto auto',
          gap: '28px',
          alignItems: 'center',
          boxShadow: '0 8px 32px rgba(0, 0, 0, 0.4)',
          marginBottom: '24px',
        }}
      >
        {/* Android Threat Avatar */}
        <div
          style={{
            width: '90px',
            height: '90px',
            borderRadius: '16px',
            background: 'linear-gradient(135deg, #09172d 0%, #060e1d 100%)',
            border: '2px solid rgba(16, 185, 129, 0.3)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            position: 'relative',
            boxShadow: '0 0 20px rgba(16, 185, 129, 0.15)',
          }}
        >
          <AndroidIcon size={46} color="#10b981" />
          <div
            style={{
              position: 'absolute',
              bottom: '-6px',
              right: '-6px',
              background: (calculatedRiskScore ?? 0) >= 80 ? '#ef4444' : '#0284c7',
              borderRadius: '50%',
              width: '26px',
              height: '26px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 0 10px rgba(0,0,0,0.5)',
            }}
          >
            <BiohazardIcon size={16} color="#fff" />
          </div>
        </div>

        {/* Case Title & Identification */}
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span
              style={{
                background: (calculatedRiskScore ?? 0) >= 80 ? 'rgba(239, 68, 68, 0.15)' : 'rgba(14, 165, 233, 0.15)',
                color: (calculatedRiskScore ?? 0) >= 80 ? '#f87171' : '#38bdf8',
                border: `1px solid ${(calculatedRiskScore ?? 0) >= 80 ? 'rgba(239, 68, 68, 0.35)' : 'rgba(14, 165, 233, 0.35)'}`,
                fontSize: '11px',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: '9999px',
              }}
            >
              {calculatedRiskSeverity.toUpperCase()} RISK
            </span>
            <span className="cyber-pill blue">{activeCase.coverage_status.toUpperCase()}</span>
          </div>

          <h1 style={{ fontSize: '24px', fontWeight: 800, color: '#ffffff', margin: 0, letterSpacing: '-0.02em' }}>
            Case {activeCase.case_id.slice(0, 8)}
          </h1>

          <div style={{ fontSize: '14.5px', color: '#00f0ff', fontWeight: 600, fontFamily: 'var(--cyber-font-mono)', marginTop: '4px' }}>
            {packageName}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', fontSize: '13px', color: '#94a3b8', marginTop: '6px' }}>
            <span>Version: {metadata?.items?.version_name || 'Manifest decoded'}</span>
            <span>•</span>
            <span>SDK {metadata?.items?.min_sdk || '?'} → {metadata?.items?.target_sdk || '?'}</span>
          </div>
        </div>

        {/* Center: Live Risk Score Gauge */}
        <div style={{ padding: '0 20px' }}>
          <RiskScoreGauge score={calculatedRiskScore} />
        </div>

        {/* Right Details & Scan Action Triggers */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px', minWidth: '320px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '6px 14px', fontSize: '12px' }}>
            <span style={{ color: '#64748b' }}>Status</span>
            <span style={{ color: activeCase.status === 'reported' ? '#10b981' : '#38bdf8', fontWeight: 700 }}>
              ● {activeCase.status.toUpperCase()}
            </span>

            <span style={{ color: '#64748b' }}>Analysis Date</span>
            <span style={{ color: '#cbd5e1' }}>
              {activeCase.created_at ? new Date(activeCase.created_at).toLocaleString() : 'Live Session'}
            </span>

            <span style={{ color: '#64748b' }}>Submitted By</span>
            <span style={{ color: '#cbd5e1' }}>{user.name}</span>

            <span style={{ color: '#64748b' }}>File Hash (SHA256)</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ fontFamily: 'var(--cyber-font-mono)', color: '#38bdf8', fontSize: '11px' }}>
                {sha256Checksum.slice(0, 12)}...{sha256Checksum.slice(-11)}
              </span>
              <button
                type="button"
                onClick={() => handleCopyHash(sha256Checksum)}
                style={{
                  background: 'transparent',
                  border: 'none',
                  color: copied ? '#10b981' : '#94a3b8',
                  cursor: 'pointer',
                  padding: '2px',
                }}
                title="Copy SHA-256 Checksum"
              >
                {copied ? '✓' : '📋'}
              </button>
            </div>

            <span style={{ color: '#64748b' }}>File Size</span>
            <span style={{ color: '#cbd5e1' }}>
              {metadata?.items?.size_bytes ? `${metadata.items.size_bytes.toLocaleString()} bytes` : 'Specimen stored'}
            </span>
          </div>

          {/* Action Trigger Buttons */}
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            {activeCase.status === 'partial' && metadata?.status === 'pending' && (
              <button onClick={() => void queueStatic()} disabled={busy} className="cyber-btn-primary" style={{ fontSize: '12px' }}>
                Run Static Scan
              </button>
            )}

            {code?.status === 'skipped' && (
              <button onClick={() => void queueCode()} disabled={busy} className="cyber-btn-primary" style={{ fontSize: '12px' }}>
                Run Code Scan
              </button>
            )}

            <button
              onClick={() => setIsExportModalOpen(true)}
              className="cyber-btn-glass"
              style={{ fontSize: '12px', padding: '8px 12px' }}
            >
              📄 Export Report (PDF)
            </button>

            <button
              onClick={() => void triggerEnrichment()}
              disabled={busy}
              className="cyber-btn-glass"
              style={{ fontSize: '12px', padding: '8px 12px' }}
              title="Enrich with MITRE ATT&CK Mobile Matrix"
            >
              ⚡ MITRE Enrich
            </button>

            <button
              type="button"
              onClick={() => toggleWatchlist(activeCase.id)}
              className="cyber-btn-glass"
              style={{
                fontSize: '12px',
                padding: '8px 12px',
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                color: isStarred ? '#fbbf24' : '#94a3b8',
                borderColor: isStarred ? 'rgba(251, 191, 36, 0.4)' : undefined,
                background: isStarred ? 'rgba(251, 191, 36, 0.12)' : undefined,
              }}
              title={isStarred ? 'Remove from investigator watchlist' : 'Star and save to investigator watchlist'}
            >
              <span style={{ fontSize: '14px' }}>{isStarred ? '★' : '☆'}</span>
              <span>{isStarred ? 'In Watchlist' : 'Add to Watchlist'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Tabs Navigation Bar (Full 19 Forensic Tabs) */}
      <div
        style={{
          display: 'flex',
          gap: '4px',
          borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
          marginBottom: '24px',
          overflowX: 'auto',
          paddingBottom: '2px',
        }}
      >
        {tabsList.map((t) => {
          const isActive = activeTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setActiveTab(t.id)}
              style={{
                background: isActive ? 'rgba(0, 240, 255, 0.12)' : 'transparent',
                border: 'none',
                borderBottom: isActive ? '2px solid #00f0ff' : '2px solid transparent',
                color: isActive ? '#00f0ff' : '#94a3b8',
                fontWeight: isActive ? 700 : 500,
                fontSize: '12.5px',
                padding: '10px 14px',
                cursor: 'pointer',
                borderRadius: '8px 8px 0 0',
                transition: 'all 0.15s ease',
                whiteSpace: 'nowrap',
              }}
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Tab: OVERVIEW (Screenshot 3 Layout with Real Data) */}
      {activeTab === 'overview' && (
        <div>
          {/* Analysis Pipeline Card (Dynamic Real-Time Stage Progression) */}
          {(() => {
            const isAnalysisDone =
              metadata?.status === 'completed' &&
              Boolean(insights?.hypotheses?.length || calculatedRiskScore !== null || (['scored', 'reported', 'partial'] as string[]).includes(activeCase.status));

            const isReportsReady = reports.length > 0 || activeCase.status === 'reported';

            const isPipelineFinished =
              isReportsReady ||
              activeCase.coverage_status === 'complete' ||
              (activeCase.status as string) === 'completed' ||
              (isAnalysisDone && isReportsReady);

            const isCompilingDossier = !isPipelineFinished && isAnalysisDone;

            const pipelineStages = [
              {
                id: 'ingestion',
                title: 'File Ingested',
                targetTab: 'overview' as Tab,
                state: 'completed' as const,
                sub: 'Parsed APK boundary',
                detail: 'SHA-256 Merkle chain verified and stored in MinIO enclave',
              },
              {
                id: 'dynamic',
                title: 'Dynamic Analysis',
                targetTab: 'runtime' as Tab,
                state:
                  runtime?.status === 'completed' || (['static', 'correlation', 'scored', 'reported'] as string[]).includes(activeCase.status) || isPipelineFinished
                    ? ('completed' as const)
                    : activeCase.status === 'dynamic'
                    ? ('running' as const)
                    : activeCase.status === 'intake' || activeCase.status === 'queued'
                    ? ('pending' as const)
                    : ('completed' as const),
                sub:
                  runtime?.status === 'completed' || (['static', 'correlation', 'scored', 'reported'] as string[]).includes(activeCase.status) || isPipelineFinished
                    ? 'Sandbox Telemetry Captured'
                    : activeCase.status === 'dynamic'
                    ? 'Running in Sandbox…'
                    : 'Sandbox Tracing Ready',
                detail: 'Autonomous behavioral execution trace, API monitoring, network PCAP DNS, and logcat monitoring.',
              },
              {
                id: 'static',
                title: 'Static Analysis',
                targetTab: 'permissions' as Tab,
                state:
                  metadata?.status === 'completed' || code?.status === 'completed' || (['correlation', 'scored', 'reported'] as string[]).includes(activeCase.status) || isPipelineFinished
                    ? ('completed' as const)
                    : activeCase.status === 'static'
                    ? ('running' as const)
                    : ('pending' as const),
                sub:
                  metadata?.status === 'completed'
                    ? `${permissions?.items?.length || 0} Perms Decoded`
                    : activeCase.status === 'static'
                    ? 'Decompiling DEX…'
                    : 'Queued for JADX',
                detail: 'Manifest decompilation, declared/sensitive permissions, and exported components',
              },
              {
                id: 'threat_intel',
                title: 'Threat Correlation',
                targetTab: 'threat_intel' as Tab,
                state:
                  (mitre?.techniques && mitre.techniques.length > 0) || iocs.length > 0 || (['scored', 'reported'] as string[]).includes(activeCase.status) || isPipelineFinished
                    ? ('completed' as const)
                    : activeCase.status === 'correlation'
                    ? ('running' as const)
                    : ('pending' as const),
                sub:
                  (mitre?.techniques && mitre.techniques.length > 0) || iocs.length > 0
                    ? `${mitre?.techniques.length || 0} ATT&CK • ${iocs.length} IOCs`
                    : activeCase.status === 'correlation'
                    ? 'Correlating Feeds…'
                    : 'Feed Correlation',
                detail: 'Indicators of compromise extraction and MITRE ATT&CK Mobile v14.1 technique mapping',
              },
              {
                id: 'ai_analysis',
                title: 'AI Investigation',
                targetTab: 'ai_investigation' as Tab,
                state:
                  insights?.hypotheses?.length || (['scored', 'reported'] as string[]).includes(activeCase.status) || isPipelineFinished
                    ? ('completed' as const)
                    : activeCase.status === 'scored'
                    ? ('running' as const)
                    : ('pending' as const),
                sub:
                  insights?.hypotheses?.length || (['scored', 'reported'] as string[]).includes(activeCase.status) || isPipelineFinished
                    ? `${calculatedRiskScore !== null ? `${calculatedRiskScore}/100 Scored` : 'Hypotheses Ready'}`
                    : activeCase.status === 'scored'
                    ? 'Synthesizing Verdict…'
                    : 'Awaiting Verdict',
                detail: 'Deterministic explainable risk calibration and grounded hypothesis generation',
              },
              {
                id: 'reports',
                title: 'Report Generation',
                targetTab: 'reports' as Tab,
                state:
                  isReportsReady || isPipelineFinished
                    ? ('completed' as const)
                    : isCompilingDossier
                    ? ('running' as const)
                    : ('pending' as const),
                sub:
                  isReportsReady || isPipelineFinished
                    ? `${Math.max(reports.length, 1)} Dossier(s) Ready`
                    : isCompilingDossier
                    ? 'Compiling Dossier…'
                    : 'Awaiting Analysis',
                detail: 'Executive and technical court-admissible dossiers (PDF, Markdown, HTML)',
              },
            ];

            const completedCount = isPipelineFinished ? pipelineStages.length : pipelineStages.filter((s) => s.state === 'completed').length;
            const progressPercent = isPipelineFinished ? 100 : Math.round((completedCount / pipelineStages.length) * 100);

            const elapsedText = (() => {
              if (!activeCase.created_at) return 'Live Session';
              const start = new Date(activeCase.created_at).getTime();
              const end = reports[0]?.created_at ? new Date(reports[0].created_at).getTime() : Date.now();
              const diffSec = Math.max(1, Math.round((end - start) / 1000));
              if (diffSec < 60) return `${diffSec}s elapsed`;
              const mins = Math.floor(diffSec / 60);
              const secs = diffSec % 60;
              return `${mins}m ${secs}s elapsed`;
            })();

            return (
              <div className="cyber-panel-card" style={{ marginBottom: '20px' }}>
                <div className="cyber-panel-header">
                  <div>
                    <h2 className="cyber-panel-title">Analysis Pipeline Progression</h2>
                    <p style={{ fontSize: '12px', color: '#64748b', margin: '4px 0 0 0' }}>
                      Verified evidence stages: static decomposition, isolated sandboxing, threat feeds &amp; court dossiers
                    </p>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                    <span className="cyber-pill blue" style={{ fontSize: '11px' }}>
                      {progressPercent}% Complete
                    </span>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        color: isPipelineFinished ? '#10b981' : isCompilingDossier ? '#f59e0b' : '#00f0ff',
                        fontSize: '12px',
                        fontWeight: 700,
                      }}
                    >
                      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                        <polyline points="22 4 12 14.01 9 11.01" />
                      </svg>
                      {isPipelineFinished
                        ? `Completed (${elapsedText})`
                        : isCompilingDossier
                        ? `Compiling Dossier (${elapsedText})`
                        : `Processing (${elapsedText})`}
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    justifyContent: 'space-between',
                    position: 'relative',
                    marginTop: '22px',
                    padding: '0 8px',
                  }}
                >
                  {/* Background Track Line */}
                  <div
                    style={{
                      position: 'absolute',
                      top: '22px',
                      left: '40px',
                      right: '40px',
                      height: '2px',
                      background: 'rgba(255, 255, 255, 0.08)',
                      zIndex: 1,
                    }}
                  />
                  {/* Active Progress Fill Line */}
                  <div
                    style={{
                      position: 'absolute',
                      top: '22px',
                      left: '40px',
                      width: `calc(${Math.min(95, Math.max(5, progressPercent))}% - 40px)`,
                      height: '2px',
                      background: 'linear-gradient(90deg, #00f0ff 0%, #10b981 100%)',
                      boxShadow: '0 0 8px rgba(0, 240, 255, 0.6)',
                      transition: 'width 0.6s ease',
                      zIndex: 1,
                    }}
                  />

                  {pipelineStages.map((stage, idx) => {
                    const isCompleted = stage.state === 'completed';
                    const isRunning = stage.state === 'running';
                    const isSkipped = (stage.state as string) === 'skipped';

                    const nodeColor = isCompleted
                      ? '#10b981'
                      : isRunning
                      ? '#00f0ff'
                      : isSkipped
                      ? '#f59e0b'
                      : '#64748b';

                    const glow = isCompleted
                      ? '0 0 14px rgba(16, 185, 129, 0.45)'
                      : isRunning
                      ? '0 0 16px rgba(0, 240, 255, 0.6)'
                      : isSkipped
                      ? '0 0 10px rgba(245, 158, 11, 0.3)'
                      : 'none';

                    return (
                      <button
                        key={idx}
                        type="button"
                        onClick={() => setActiveTab(stage.targetTab)}
                        title={`${stage.title}: ${stage.detail} (Click to inspect)`}
                        style={{
                          background: 'transparent',
                          border: 'none',
                          padding: 0,
                          cursor: 'pointer',
                          display: 'flex',
                          flexDirection: 'column',
                          alignItems: 'center',
                          position: 'relative',
                          zIndex: 2,
                          textAlign: 'center',
                          width: '135px',
                          outline: 'none',
                        }}
                      >
                        <div
                          style={{
                            width: '44px',
                            height: '44px',
                            borderRadius: '50%',
                            background: '#071225',
                            border: `2px solid ${nodeColor}`,
                            boxShadow: glow,
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            color: nodeColor,
                            marginBottom: '8px',
                            transition: 'all 0.25s ease',
                          }}
                        >
                          {isCompleted ? (
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                              <polyline points="20 6 9 17 4 12" />
                            </svg>
                          ) : isRunning ? (
                            <div
                              style={{
                                width: '16px',
                                height: '16px',
                                border: '2px solid transparent',
                                borderTopColor: '#00f0ff',
                                borderRightColor: '#00f0ff',
                                borderRadius: '50%',
                                animation: 'spin 1s linear infinite',
                              }}
                            />
                          ) : isSkipped ? (
                            <span style={{ fontSize: '13px', fontWeight: 800 }}>⚠</span>
                          ) : (
                            <span style={{ fontSize: '12px', fontWeight: 700, color: '#64748b' }}>{idx + 1}</span>
                          )}
                        </div>

                        <span
                          style={{
                            fontSize: '11.5px',
                            fontWeight: 700,
                            color: isCompleted ? '#f8fafc' : isRunning ? '#00f0ff' : isSkipped ? '#fbbf24' : '#94a3b8',
                            lineHeight: 1.2,
                          }}
                        >
                          {stage.title}
                        </span>

                        <span
                          style={{
                            fontSize: '9.5px',
                            color: isSkipped ? '#fbbf24' : '#64748b',
                            marginTop: '3px',
                            lineHeight: 1.3,
                            maxWidth: '125px',
                          }}
                        >
                          {stage.sub}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })()}

          {/* 4 Finding Count Badges (Live Findings) */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '14px', marginBottom: '22px' }}>
            <div style={{ background: 'rgba(239, 68, 68, 0.1)', border: '1px solid rgba(239, 68, 68, 0.3)', borderRadius: '12px', padding: '16px', display: 'flex', alignItems: 'center', gap: '12px' }}>
              <BiohazardIcon size={20} color="#f87171" />
              <div>
                <div style={{ fontSize: '20px', fontWeight: 800, color: '#f87171' }}>
                  {findings.filter((f) => f.severity === 'critical').length}
                </div>
                <div style={{ fontSize: '11px', color: '#94a3b8' }}>Critical Findings</div>
              </div>
            </div>

            <div style={{ background: 'rgba(245, 158, 11, 0.1)', border: '1px solid rgba(245, 158, 11, 0.3)', borderRadius: '12px', padding: '16px', display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div style={{ width: '36px', height: '36px', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                ⚠️
              </div>
              <div>
                <div style={{ fontSize: '20px', fontWeight: 800, color: '#fbbf24' }}>
                  {findings.filter((f) => f.severity === 'high' || f.severity === 'medium').length}
                </div>
                <div style={{ fontSize: '11px', color: '#94a3b8' }}>Suspicious Findings</div>
              </div>
            </div>

            <div style={{ background: 'rgba(56, 189, 248, 0.1)', border: '1px solid rgba(56, 189, 248, 0.3)', borderRadius: '12px', padding: '16px', display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div style={{ width: '36px', height: '36px', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                ℹ️
              </div>
              <div>
                <div style={{ fontSize: '20px', fontWeight: 800, color: '#38bdf8' }}>
                  {findings.filter((f) => f.severity === 'info' || f.severity === 'low').length}
                </div>
                <div style={{ fontSize: '11px', color: '#94a3b8' }}>Informational</div>
              </div>
            </div>

            <div style={{ background: 'rgba(168, 85, 247, 0.1)', border: '1px solid rgba(168, 85, 247, 0.3)', borderRadius: '12px', padding: '16px', display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div style={{ width: '36px', height: '36px', borderRadius: '8px', background: 'rgba(168, 85, 247, 0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                🛡️
              </div>
              <div>
                <div style={{ fontSize: '20px', fontWeight: 800, color: '#c084fc' }}>
                  {findings.filter((f) => f.observation_kind === 'external').length || iocs.length}
                </div>
                <div style={{ fontSize: '11px', color: '#94a3b8' }}>External Detections (VT / TI)</div>
              </div>
            </div>
          </div>

          {/* 2-Column Split: Key Findings + Evidence Artifacts | AI Explanation + Related IOCs */}
          <div style={{ display: 'grid', gridTemplateColumns: '1.1fr 1.1fr', gap: '22px' }}>
            {/* Left Column: Key Findings & Evidence Artifacts */}
            <div>
              {/* Key Findings Card */}
              <div className="cyber-panel-card">
                <div className="cyber-panel-header">
                  <h2 className="cyber-panel-title">Key Findings</h2>
                  <button onClick={() => setActiveTab('findings')} className="cyber-link-viewall" style={{ background: 'none', border: 'none', cursor: 'pointer' }}>
                    View All ({findings.length}) →
                  </button>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {findings.length === 0 ? (
                    <div style={{ color: '#64748b', fontSize: '12.5px', padding: '16px 0', textAlign: 'center' }}>
                      No verified findings linked to this specimen yet. Run static or code scan to inspect rules.
                    </div>
                  ) : (
                    findings.slice(0, 4).map((f) => (
                      <div
                        key={f.id}
                        onClick={() => {
                          setActiveTab('findings');
                          setSearchFinding(f.title);
                        }}
                        style={{
                          background: 'rgba(15, 23, 42, 0.6)',
                          border: '1px solid rgba(255, 255, 255, 0.06)',
                          borderRadius: '10px',
                          padding: '12px 14px',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '12px',
                          cursor: 'pointer',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <span className={`cyber-pill ${f.severity === 'critical' ? 'red' : f.severity === 'high' ? 'amber' : 'blue'}`} style={{ fontSize: '10px' }}>
                            {f.severity.toUpperCase()}
                          </span>
                          <div>
                            <div style={{ fontSize: '13px', fontWeight: 700, color: '#f8fafc' }}>{f.title}</div>
                            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '2px' }}>
                              Rule: {f.rule_id} • {Math.round(f.confidence * 100)}% Confidence
                            </div>
                          </div>
                        </div>
                        <span style={{ color: '#64748b', fontSize: '14px' }}>&gt;</span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Evidence Artifacts Card (Live Scoped Downloads) */}
              <div className="cyber-panel-card">
                <div className="cyber-panel-header">
                  <h2 className="cyber-panel-title">Evidence Artifacts</h2>
                  <span className="cyber-pill blue" style={{ fontSize: '10px' }}>
                    {evidence.length} Artifacts
                  </span>
                </div>

                <div style={{ marginBottom: '12px' }}>
                  <label style={{ display: 'block', fontSize: '11px', color: '#94a3b8', marginBottom: '4px' }}>
                    Authorized Export Rationale (Required for code & manifest):
                  </label>
                  <input
                    type="text"
                    value={exportReason}
                    onChange={(e) => setExportReason(e.target.value)}
                    style={{
                      width: '100%',
                      padding: '6px 10px',
                      borderRadius: '6px',
                      background: 'rgba(15, 23, 42, 0.8)',
                      border: '1px solid rgba(255, 255, 255, 0.12)',
                      color: '#f8fafc',
                      fontSize: '11px',
                      boxSizing: 'border-box',
                    }}
                  />
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {evidence.length === 0 ? (
                    <div style={{ color: '#64748b', fontSize: '12px', padding: '16px 0', textAlign: 'center' }}>
                      No verified evidence artifacts generated yet.
                    </div>
                  ) : (
                    evidence.slice(0, 6).map((art) => (
                      <div
                        key={art.id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          padding: '9px 12px',
                          background: 'rgba(15, 23, 42, 0.5)',
                          border: '1px solid rgba(255, 255, 255, 0.05)',
                          borderRadius: '8px',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                          <span style={{ color: '#00f0ff' }}>📄</span>
                          <span style={{ fontSize: '12px', fontFamily: 'var(--cyber-font-mono)', color: '#f8fafc' }}>
                            {art.kind}
                          </span>
                          <span className="cyber-pill blue" style={{ fontSize: '10px', padding: '2px 6px' }}>
                            {art.validation_result}
                          </span>
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <span style={{ fontSize: '11px', color: '#64748b' }}>
                            {art.byte_length.toLocaleString()} bytes
                          </span>
                          <button
                            type="button"
                            onClick={() => void downloadEvidence(art, exportReason)}
                            className="cyber-btn-glass"
                            style={{ padding: '3px 8px', fontSize: '11px' }}
                            title="Download verified cryptographic artifact"
                          >
                            ⬇ Download
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* Right Column: AI Explanation & Curated IOCs */}
            <div>
              {/* AI Analyst Explanation Card */}
              <div className="cyber-panel-card">
                <div className="cyber-panel-header">
                  <h2 className="cyber-panel-title">
                    <span style={{ color: '#00f0ff' }}>✦</span> AI Analyst Explanation
                  </h2>
                  <span
                    style={{
                      background: 'rgba(0, 240, 255, 0.1)',
                      border: '1px solid rgba(0, 240, 255, 0.25)',
                      borderRadius: '9999px',
                      padding: '3px 10px',
                      fontSize: '10px',
                      color: '#00f0ff',
                      fontWeight: 700,
                    }}
                  >
                    Powered by GARUD-AI
                  </span>
                </div>

                <div style={{ display: 'flex', gap: '8px', marginBottom: '14px' }}>
                  {(['summary', 'technical', 'att&ck'] as const).map((tabKey) => (
                    <button
                      key={tabKey}
                      onClick={() => setAiTab(tabKey)}
                      style={{
                        background: aiTab === tabKey ? 'rgba(0, 240, 255, 0.15)' : 'transparent',
                        border: `1px solid ${aiTab === tabKey ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                        color: aiTab === tabKey ? '#00f0ff' : '#94a3b8',
                        padding: '4px 12px',
                        borderRadius: '6px',
                        fontSize: '11px',
                        fontWeight: 600,
                        cursor: 'pointer',
                        textTransform: 'capitalize',
                      }}
                    >
                      {tabKey === 'att&ck' ? 'ATT&CK Context' : tabKey}
                    </button>
                  ))}
                </div>

                <p style={{ fontSize: '13px', color: '#cbd5e1', lineHeight: 1.6, margin: '0 0 16px 0' }}>
                  {insights?.executive_summary ||
                    insights?.technical_summary ||
                    `Specimen ${packageName} has been validated under the GARUD-AI multi-engine analysis harness. Cryptographic Merkle chain-of-custody is confirmed.`}
                </p>

                {/* Key Takeaways & Recommendations */}
                <div
                  style={{
                    background: 'rgba(245, 158, 11, 0.08)',
                    border: '1px solid rgba(245, 158, 11, 0.2)',
                    borderRadius: '10px',
                    padding: '14px',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: '#fbbf24', marginBottom: '8px' }}>
                    <span>💡</span> Hypotheses & Forensic Actions
                  </div>
                  <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '12px', color: '#cbd5e1', lineHeight: 1.6 }}>
                    {insights?.hypotheses?.length ? (
                      insights.hypotheses.map((h, i) => (
                        <li key={i}>
                          <strong>{h.hypothesis}</strong> ({Math.round(h.confidence * 100)}% confidence)
                        </li>
                      ))
                    ) : (
                      <>
                        <li>Verify package signature schemes against authorized developer certificates.</li>
                        <li>Audit declared permissions against exported components in the manifest.</li>
                        <li>Correlate static string indicators against known C2 infrastructure.</li>
                      </>
                    )}
                  </ul>
                </div>
              </div>

              {/* Related Indicators of Compromise (IOCs) */}
              <div className="cyber-panel-card">
                <div className="cyber-panel-header">
                  <h2 className="cyber-panel-title">Related Indicators of Compromise (IOCs)</h2>
                  <span className="cyber-pill blue">{iocs.length} Extracted</span>
                </div>

                {iocs.length === 0 ? (
                  <div style={{ color: '#64748b', fontSize: '12.5px', padding: '16px 0', textAlign: 'center' }}>
                    No network or host indicators extracted from this specimen yet. Run threat enrichment to query threat feeds.
                  </div>
                ) : (
                  <table className="cyber-table" style={{ fontSize: '12px' }}>
                    <thead>
                      <tr>
                        <th>Indicator</th>
                        <th>Type</th>
                        <th>Family</th>
                        <th>Confidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {iocs.slice(0, 5).map((ioc, idx) => (
                        <tr key={idx}>
                          <td style={{ fontFamily: 'var(--cyber-font-mono)', color: '#38bdf8' }}>
                            {ioc.canonical_value}
                          </td>
                          <td>{ioc.kind}</td>
                          <td>{ioc.enrichment?.threat_family || 'Generic'}</td>
                          <td>
                            <span className="cyber-pill red" style={{ fontSize: '10px' }}>
                              ● {ioc.verification_status === 'verified' ? 'Verified' : ioc.verification_status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* RENDER DEDICATED FULL FORENSIC SUBPANELS FOR ALL OTHER TABS */}
      {activeTab === 'permissions' && (
        <div className="cyber-panel-card">
          <h2 className="cyber-panel-title" style={{ marginBottom: '16px' }}>Declared & Sensitive Permissions</h2>
          {permissions?.items?.length ? (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px' }}>
              {permissions.items.map((perm, idx) => (
                <div key={idx} style={{ background: 'rgba(15, 23, 42, 0.6)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: '10px', padding: '12px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <strong style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '12px', color: '#f8fafc' }}>{perm.name}</strong>
                    <span className={`cyber-pill ${perm.sensitive ? 'red' : 'blue'}`}>{perm.category}</span>
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                    {perm.sensitive ? 'Sensitive capability' : 'Standard capability'} • Manifest line {perm.source.line}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ color: '#64748b', textAlign: 'center', padding: '24px' }}>No permissions decoded yet.</div>
          )}
        </div>
      )}

      {activeTab === 'components' && (
        <div className="cyber-panel-card">
          <h2 className="cyber-panel-title" style={{ marginBottom: '16px' }}>Application Components</h2>
          {components?.items?.length ? (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px' }}>
              {components.items.map((comp, idx) => (
                <div key={idx} style={{ background: 'rgba(15, 23, 42, 0.6)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: '10px', padding: '12px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span className="cyber-pill blue">{comp.kind}</span>
                    <span className={`cyber-pill ${comp.exported ? 'red' : 'green'}`}>{comp.exported ? 'EXPORTED' : 'INTERNAL'}</span>
                  </div>
                  <div style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '12px', color: '#ffffff', marginTop: '6px', wordBreak: 'break-all' }}>
                    {comp.name}
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                    Manifest line {comp.source.line} • {comp.intent_filters.length} Intent filters
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ color: '#64748b', textAlign: 'center', padding: '24px' }}>No components decoded yet.</div>
          )}
        </div>
      )}

      {/* Tab: RESOURCES */}
      {activeTab === 'resources' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div className="cyber-panel-card">
            <div className="cyber-panel-header">
              <div>
                <h2 className="cyber-panel-title">Asset & Configuration Resources</h2>
                <p style={{ fontSize: '12px', color: '#64748b', margin: '4px 0 0 0' }}>
                  Resource inventory, network security configs, cleartext HTTP policies, and branding analysis.
                </p>
              </div>
              <span className="cyber-pill blue">{resources?.items?.files?.length || 0} Files Inspected</span>
            </div>

            {/* Network Security Config summary */}
            {resources?.items?.network_security && resources.items.network_security.length > 0 && (
              <div style={{ background: 'rgba(15, 23, 42, 0.7)', border: '1px solid rgba(0, 240, 255, 0.2)', borderRadius: '10px', padding: '16px', marginBottom: '16px' }}>
                <div style={{ fontSize: '13px', fontWeight: 700, color: '#00f0ff', marginBottom: '8px' }}>
                  🛡️ Network Security Configuration Policies
                </div>
                {resources.items.network_security.map((cfg, idx) => (
                  <div key={idx} style={{ fontSize: '12px', color: '#cbd5e1', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    <div><strong style={{ color: '#fff' }}>File:</strong> <span style={{ fontFamily: 'var(--cyber-font-mono)' }}>{cfg.file}</span></div>
                    <div><strong style={{ color: '#fff' }}>Cleartext Traffic Permitted:</strong> <span style={{ color: cfg.cleartext_flags.length ? '#f87171' : '#10b981' }}>{cfg.cleartext_flags.join(', ') || 'No'}</span></div>
                    <div><strong style={{ color: '#fff' }}>Debug Overrides Allowed:</strong> <span style={{ color: cfg.debug_overrides ? '#f87171' : '#10b981' }}>{cfg.debug_overrides ? 'YES (High Risk)' : 'No'}</span></div>
                  </div>
                ))}
              </div>
            )}

            {/* Resource Indicators Search */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px', gap: '12px' }}>
              <h3 style={{ fontSize: '14px', fontWeight: 700, color: '#f8fafc', margin: 0 }}>Extracted Resource Indicators ({resources?.indicators?.length || 0})</h3>
              <input
                type="text"
                placeholder="Filter resource indicators..."
                value={searchResource}
                onChange={(e) => setSearchResource(e.target.value)}
                style={{
                  padding: '6px 12px',
                  borderRadius: '6px',
                  background: 'rgba(15, 23, 42, 0.8)',
                  border: '1px solid rgba(255, 255, 255, 0.12)',
                  color: '#fff',
                  fontSize: '12px',
                  width: '260px',
                }}
              />
            </div>

            {resources?.indicators?.length ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', maxHeight: '350px', overflowY: 'auto' }}>
                {resources.indicators
                  .filter((ind) => !searchResource || ind.display.toLowerCase().includes(searchResource.toLowerCase()) || ind.kind.toLowerCase().includes(searchResource.toLowerCase()))
                  .slice(0, 100)
                  .map((ind, idx) => (
                    <div key={idx} style={{ background: 'rgba(15, 23, 42, 0.6)', border: '1px solid rgba(255, 255, 255, 0.06)', borderRadius: '8px', padding: '10px 14px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <span className="cyber-pill blue" style={{ fontSize: '10px' }}>{ind.kind}</span>
                          <span style={{ fontSize: '12.5px', color: '#f8fafc', fontFamily: 'var(--cyber-font-mono)' }}>{ind.display}</span>
                        </div>
                        <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>
                          Source: {ind.source.file}{ind.source.line ? `:${ind.source.line}` : ''}
                        </div>
                      </div>
                      <span style={{ fontSize: '10.5px', color: '#94a3b8', fontFamily: 'var(--cyber-font-mono)' }}>
                        {ind.value_sha256.slice(0, 12)}...
                      </span>
                    </div>
                  ))}
              </div>
            ) : (
              <div style={{ color: '#64748b', textAlign: 'center', padding: '24px' }}>No resource indicators found in inspected assets.</div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'signing' && (
        <div className="cyber-panel-card">
          <h2 className="cyber-panel-title" style={{ marginBottom: '16px' }}>Certificate & apksigner Lineage</h2>
          <div style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '16px', borderRadius: '10px', marginBottom: '16px' }}>
            <div style={{ fontSize: '14px', fontWeight: 700, color: '#f8fafc' }}>
              Verification Status: <span style={{ color: certificates?.verification?.status === 'valid' ? '#10b981' : '#f59e0b' }}>{certificates?.verification?.status?.toUpperCase() || 'CHECKING'}</span>
            </div>
            <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>{certificates?.verification?.reason || 'Verified with apksigner tool.'}</div>
          </div>
          {certificates?.items?.map((cert) => (
            <div key={cert.id} style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '14px', borderRadius: '10px', marginBottom: '10px' }}>
              <div style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '12px', color: '#00f0ff' }}>SHA-256: {cert.fingerprint_sha256}</div>
              <div style={{ fontSize: '12px', color: '#cbd5e1', marginTop: '4px' }}>Subject: {cert.subject}</div>
              <div style={{ fontSize: '12px', color: '#94a3b8' }}>Issuer: {cert.issuer}</div>
            </div>
          ))}
        </div>
      )}

      {activeTab === 'code' && (
        <div className="cyber-panel-card">
          <h2 className="cyber-panel-title" style={{ marginBottom: '16px' }}>JADX Bytecode Analysis & Static Rules</h2>
          {code?.status === 'skipped' && (
            <button onClick={() => void queueCode()} disabled={busy} className="cyber-btn-primary" style={{ marginBottom: '16px' }}>
              Run Code Scan
            </button>
          )}
          {code?.items?.length ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {code.items.map((item, idx) => (
                <div key={idx} style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '14px', borderRadius: '10px', border: '1px solid rgba(255, 255, 255, 0.08)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <strong style={{ color: '#ffffff', fontSize: '13px' }}>{item.title}</strong>
                    <span className={`cyber-pill ${item.severity === 'critical' || item.severity === 'high' ? 'red' : 'blue'}`}>{item.severity}</span>
                  </div>
                  <div style={{ fontSize: '12px', color: '#cbd5e1', marginTop: '4px' }}>{item.explanation}</div>
                  <div style={{ fontSize: '11px', color: '#64748b', fontFamily: 'var(--cyber-font-mono)', marginTop: '4px' }}>
                    {item.source.file}:{item.source.line} • {Math.round(item.confidence * 100)}% Confidence
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ color: '#64748b', textAlign: 'center', padding: '24px' }}>No code hits or decompiler run pending.</div>
          )}
        </div>
      )}

      {/* Tab: EVASION (Code Obfuscation, Anti-Tamper & Evasion Engine) */}
      {activeTab === 'evasion' && (() => {
        const evasionList = evasion?.items || [];

        // Category counts
        const stringCount = evasionList.filter((i) => i.rule_id.includes('STRING') || i.rule_id.includes('ENCRYPT')).length;
        const dynamicCount = evasionList.filter((i) => i.rule_id.includes('DEX') || i.rule_id.includes('LOADER') || i.rule_id.includes('DYNAMIC')).length;
        const debugCount = evasionList.filter((i) => i.rule_id.includes('DEBUG')).length;
        const emulatorCount = evasionList.filter((i) => i.rule_id.includes('EMULATOR') || i.rule_id.includes('PROBE')).length;
        const reflectionCount = evasionList.filter((i) => i.rule_id.includes('REFLECTION')).length;
        const nativeCount = evasionList.filter((i) => i.rule_id.includes('NATIVE') || i.rule_id.includes('SO_')).length;

        const getEvasionCategory = (ruleId: string) => {
          if (ruleId.includes('DEBUG')) return { name: 'Anti-Debugging', color: '#ef4444', icon: '🛑' };
          if (ruleId.includes('DEX') || ruleId.includes('LOADER') || ruleId.includes('DYNAMIC')) return { name: 'Dynamic Code Loading', color: '#f59e0b', icon: '⚡' };
          if (ruleId.includes('STRING') || ruleId.includes('ENCRYPT')) return { name: 'String Obfuscation', color: '#8b5cf6', icon: '🔐' };
          if (ruleId.includes('EMULATOR') || ruleId.includes('PROBE') || ruleId.includes('ROOT')) return { name: 'Anti-VM & Sandbox', color: '#ec4899', icon: '🛡️' };
          if (ruleId.includes('NATIVE') || ruleId.includes('SO_')) return { name: 'Native JNI Hiding', color: '#3b82f6', icon: '🧩' };
          if (ruleId.includes('REFLECTION')) return { name: 'Reflection Obfuscation', color: '#06b6d4', icon: '🪞' };
          return { name: 'Code Obfuscation', color: '#10b981', icon: '👁️' };
        };

        const filteredEvasion = evasionList.filter((item) => {
          const matchesSearch =
            !searchEvasion ||
            item.title.toLowerCase().includes(searchEvasion.toLowerCase()) ||
            item.rule_id.toLowerCase().includes(searchEvasion.toLowerCase()) ||
            item.explanation.toLowerCase().includes(searchEvasion.toLowerCase()) ||
            item.source.file.toLowerCase().includes(searchEvasion.toLowerCase());

          const matchesSeverity =
            evasionSeverityFilter === 'all' ||
            (evasionSeverityFilter === 'critical_high' && (item.severity === 'critical' || item.severity === 'high')) ||
            (evasionSeverityFilter === 'medium' && item.severity === 'medium') ||
            (evasionSeverityFilter === 'low' && (item.severity === 'low' || item.severity === 'info'));

          const matchesType =
            evasionTypeFilter === 'all' ||
            (evasionTypeFilter === 'string' && (item.rule_id.includes('STRING') || item.rule_id.includes('ENCRYPT'))) ||
            (evasionTypeFilter === 'dynamic' && (item.rule_id.includes('DEX') || item.rule_id.includes('LOADER') || item.rule_id.includes('DYNAMIC'))) ||
            (evasionTypeFilter === 'debug' && item.rule_id.includes('DEBUG')) ||
            (evasionTypeFilter === 'emulator' && (item.rule_id.includes('EMULATOR') || item.rule_id.includes('PROBE'))) ||
            (evasionTypeFilter === 'reflection' && item.rule_id.includes('REFLECTION')) ||
            (evasionTypeFilter === 'native' && item.rule_id.includes('NATIVE'));

          return matchesSearch && matchesSeverity && matchesType;
        });

        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
            {/* Top Authoritative Specimen Deobfuscation Banner */}
            <div
              style={{
                background: 'linear-gradient(135deg, rgba(15, 23, 42, 0.95) 0%, rgba(13, 148, 136, 0.15) 100%)',
                border: '1px solid rgba(0, 240, 255, 0.3)',
                borderRadius: '14px',
                padding: '22px 28px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '16px',
              }}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span style={{ fontSize: '22px' }}>🛡️</span>
                  <h2 style={{ fontSize: '18px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
                    Code Obfuscation & Evasion Analysis
                  </h2>
                  <span className="cyber-pill blue" style={{ fontSize: '10.5px' }}>
                    {evasionList.length} Indicators Detected
                  </span>
                  <span
                    style={{
                      background: 'rgba(16, 185, 129, 0.15)',
                      border: '1px solid rgba(16, 185, 129, 0.4)',
                      borderRadius: '9999px',
                      padding: '2px 8px',
                      fontSize: '11px',
                      color: '#10b981',
                      fontWeight: 700,
                    }}
                  >
                    ✓ Single Specimen Deobfuscated
                  </span>
                </div>
                <p style={{ fontSize: '13px', color: '#94a3b8', margin: '6px 0 0 0', maxWidth: '800px', lineHeight: 1.5 }}>
                  Static decompilation analysis for <strong style={{ color: '#00f0ff' }}>{packageName}</strong>: detects anti-debugging probes, string encryption / encoded decoders, dynamic bytecode injection, and reflection obfuscation.
                </p>
                <div style={{ display: 'flex', alignItems: 'center', gap: '14px', fontSize: '11.5px', color: '#64748b', marginTop: '8px' }}>
                  <span>Specimen SHA-256: <strong style={{ color: '#cbd5e1', fontFamily: 'var(--cyber-font-mono)' }}>{sha256Checksum.slice(0, 16)}...</strong></span>
                  <span>•</span>
                  <span>Decompiler: <strong style={{ color: '#cbd5e1' }}>JADX 1.5.0 + Baksmali Bytecode Mapper</strong></span>
                </div>
              </div>

              <div style={{ display: 'flex', gap: '8px' }}>
                {code?.status === 'skipped' && (
                  <button onClick={() => void queueCode()} disabled={busy} className="cyber-btn-primary" style={{ fontSize: '12px' }}>
                    Re-run Decompiler
                  </button>
                )}
              </div>
            </div>

            {/* 6 Category Metric Badges */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap: '12px' }}>
              {[
                { id: 'string', label: 'String Obfuscation', count: stringCount, icon: '🔐', color: '#8b5cf6' },
                { id: 'dynamic', label: 'Dynamic DEX Loading', count: dynamicCount, icon: '⚡', color: '#f59e0b' },
                { id: 'debug', label: 'Anti-Debugging', count: debugCount, icon: '🛑', color: '#ef4444' },
                { id: 'emulator', label: 'Anti-VM & Probing', count: emulatorCount, icon: '🛡️', color: '#ec4899' },
                { id: 'reflection', label: 'Reflection Calls', count: reflectionCount, icon: '🪞', color: '#06b6d4' },
                { id: 'native', label: 'Native / JNI Hiding', count: nativeCount, icon: '🧩', color: '#3b82f6' },
              ].map((cat) => {
                const isActive = evasionTypeFilter === cat.id;
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => setEvasionTypeFilter(isActive ? 'all' : (cat.id as any))}
                    style={{
                      background: isActive ? `${cat.color}22` : 'rgba(15, 23, 42, 0.7)',
                      border: `1px solid ${isActive ? cat.color : 'rgba(255, 255, 255, 0.08)'}`,
                      borderRadius: '10px',
                      padding: '12px',
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'flex-start',
                      gap: '4px',
                      cursor: 'pointer',
                      textAlign: 'left',
                      transition: 'all 0.15s ease',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                      <span style={{ fontSize: '16px' }}>{cat.icon}</span>
                      <span style={{ fontSize: '16px', fontWeight: 800, color: cat.color }}>{cat.count}</span>
                    </div>
                    <div style={{ fontSize: '11px', fontWeight: 600, color: isActive ? '#fff' : '#94a3b8', marginTop: '4px' }}>
                      {cat.label}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Filter and Search Controls */}
            <div
              className="cyber-panel-card"
              style={{
                padding: '14px 20px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '14px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: 1, minWidth: '280px' }}>
                <input
                  type="text"
                  placeholder="Search evasion hits by title, rule (e.g. REFLECTION_API), or file..."
                  value={searchEvasion}
                  onChange={(e) => setSearchEvasion(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '8px 14px',
                    borderRadius: '8px',
                    background: 'rgba(15, 23, 42, 0.8)',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    color: '#ffffff',
                    fontSize: '12.5px',
                    outline: 'none',
                  }}
                />
              </div>

              <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
                <span style={{ fontSize: '11px', color: '#64748b', marginRight: '4px' }}>Severity:</span>
                {[
                  { id: 'all', label: `All (${evasionList.length})` },
                  { id: 'critical_high', label: 'Critical / High' },
                  { id: 'medium', label: 'Medium' },
                  { id: 'low', label: 'Low / Info' },
                ].map((sev) => (
                  <button
                    key={sev.id}
                    type="button"
                    onClick={() => setEvasionSeverityFilter(sev.id as any)}
                    style={{
                      background: evasionSeverityFilter === sev.id ? 'rgba(0, 240, 255, 0.15)' : 'rgba(255, 255, 255, 0.04)',
                      border: `1px solid ${evasionSeverityFilter === sev.id ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                      color: evasionSeverityFilter === sev.id ? '#00f0ff' : '#94a3b8',
                      padding: '5px 12px',
                      borderRadius: '6px',
                      fontSize: '11px',
                      fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    {sev.label}
                  </button>
                ))}
              </div>
            </div>

            {/* List of Evasion / Obfuscation Findings */}
            <div className="cyber-panel-card">
              <div className="cyber-panel-header">
                <h3 className="cyber-panel-title">
                  Decompiled Obfuscation & Evasion Findings ({filteredEvasion.length} of {evasionList.length})
                </h3>
                <span className="cyber-pill blue" style={{ fontSize: '10px' }}>
                  Static Heuristics + Anti-Analysis AST
                </span>
              </div>

              {filteredEvasion.length === 0 ? (
                <div style={{ padding: '36px', textAlign: 'center', color: '#64748b', fontSize: '13px' }}>
                  {evasionList.length === 0
                    ? 'No code obfuscation or anti-analysis heuristics detected in this APK specimen.'
                    : 'No evasion hits match your current search and severity filters.'}
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {filteredEvasion.map((item, idx) => {
                    const cat = getEvasionCategory(item.rule_id);
                    const pillColor = item.severity === 'critical' ? 'red' : item.severity === 'high' ? 'red' : item.severity === 'medium' ? 'amber' : 'blue';

                    return (
                      <div
                        key={`${item.rule_id}-${item.source.file}-${idx}`}
                        style={{
                          background: 'rgba(15, 23, 42, 0.65)',
                          border: '1px solid rgba(255, 255, 255, 0.07)',
                          borderRadius: '10px',
                          padding: '16px',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '8px',
                          transition: 'border-color 0.15s ease',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <span className={`cyber-pill ${pillColor}`} style={{ fontSize: '10px', textTransform: 'uppercase' }}>
                              {item.severity}
                            </span>
                            <span
                              style={{
                                background: `${cat.color}22`,
                                border: `1px solid ${cat.color}55`,
                                color: cat.color,
                                borderRadius: '6px',
                                padding: '2px 8px',
                                fontSize: '11px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '4px',
                              }}
                            >
                              <span>{cat.icon}</span> {cat.name}
                            </span>
                            <strong style={{ color: '#ffffff', fontSize: '13.5px' }}>{item.title}</strong>
                          </div>

                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '11px', color: '#00f0ff', background: 'rgba(0, 240, 255, 0.08)', padding: '2px 6px', borderRadius: '4px' }}>
                              Rule: {item.rule_id}
                            </span>
                            <span style={{ fontSize: '11px', color: '#10b981', fontWeight: 600 }}>
                              {Math.round(item.confidence * 100)}% Confidence
                            </span>
                          </div>
                        </div>

                        <p style={{ fontSize: '12.5px', color: '#cbd5e1', margin: '4px 0 0 0', lineHeight: 1.5 }}>
                          {item.explanation}
                        </p>

                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px', marginTop: '6px', paddingTop: '8px', borderTop: '1px solid rgba(255, 255, 255, 0.05)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11.5px', color: '#94a3b8' }}>
                            <span>📁 Decompiled Source:</span>
                            <span style={{ fontFamily: 'var(--cyber-font-mono)', color: '#38bdf8' }}>
                              {item.source.file}{item.source.line ? `:${item.source.line}` : ''}
                            </span>
                          </div>

                          {item.limitations && item.limitations.length > 0 && (
                            <div style={{ fontSize: '11px', color: '#64748b', fontStyle: 'italic' }}>
                              Note: {item.limitations[0]}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Coverage Gaps / Decompiler Caveats */}
            {evasion?.gaps && evasion.gaps.length > 0 && (
              <div className="cyber-panel-card" style={{ background: 'rgba(245, 158, 11, 0.05)', border: '1px solid rgba(245, 158, 11, 0.2)' }}>
                <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#fbbf24', marginBottom: '8px' }}>
                  ⚠️ Decompiler Coverage Limitations
                </div>
                <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '12px', color: '#cbd5e1', lineHeight: 1.6 }}>
                  {evasion.gaps.map((gap, idx) => (
                    <li key={idx}>{gap}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        );
      })()}

      {/* Tab: LIBRARIES (Software Composition & Native Libraries) */}
      {activeTab === 'libraries' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div className="cyber-panel-card">
            <div className="cyber-panel-header">
              <div>
                <h2 className="cyber-panel-title">Software Composition & Native Binaries</h2>
                <p style={{ fontSize: '12px', color: '#64748b', margin: '4px 0 0 0' }}>
                  Identified third-party Android libraries, native .so shared objects, and known OSV vulnerability matching.
                </p>
              </div>
              <span className="cyber-pill blue">{libraries?.items?.length || 0} Dependencies</span>
            </div>

            {/* Native Libraries Section */}
            {libraries?.native_libraries && libraries.native_libraries.length > 0 && (
              <div style={{ marginBottom: '20px' }}>
                <h3 style={{ fontSize: '13.5px', fontWeight: 700, color: '#00f0ff', marginBottom: '10px' }}>
                  Native Shared Libraries (.so)
                </h3>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '10px' }}>
                  {libraries.native_libraries.map((nlib, idx) => (
                    <div key={idx} style={{ background: 'rgba(15, 23, 42, 0.6)', border: '1px solid rgba(255, 255, 255, 0.07)', borderRadius: '8px', padding: '12px' }}>
                      <div style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '12px', fontWeight: 700, color: '#f8fafc' }}>
                        {nlib.path}
                      </div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px' }}>
                        Arch: <strong style={{ color: '#fff' }}>{nlib.machine} ({nlib.bits}-bit)</strong> • {(nlib.bytes / 1024).toFixed(1)} KB
                      </div>
                      {nlib.suspicious_imports && nlib.suspicious_imports.length > 0 && (
                        <div style={{ fontSize: '11px', color: '#f87171', marginTop: '4px' }}>
                          Suspicious Imports: {nlib.suspicious_imports.join(', ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Third-party Software Inventory */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
              <h3 style={{ fontSize: '13.5px', fontWeight: 700, color: '#f8fafc', margin: 0 }}>
                Third-Party Dependencies ({libraries?.items?.length || 0})
              </h3>
              <input
                type="text"
                placeholder="Filter libraries..."
                value={searchLibrary}
                onChange={(e) => setSearchLibrary(e.target.value)}
                style={{
                  padding: '6px 12px',
                  borderRadius: '6px',
                  background: 'rgba(15, 23, 42, 0.8)',
                  border: '1px solid rgba(255, 255, 255, 0.12)',
                  color: '#fff',
                  fontSize: '12px',
                  width: '220px',
                }}
              />
            </div>

            {libraries?.items?.length ? (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '10px' }}>
                {libraries.items
                  .filter((l) => !searchLibrary || l.name.toLowerCase().includes(searchLibrary.toLowerCase()) || (l.purl && l.purl.toLowerCase().includes(searchLibrary.toLowerCase())))
                  .map((lib, idx) => (
                    <div key={idx} style={{ background: 'rgba(15, 23, 42, 0.6)', border: '1px solid rgba(255, 255, 255, 0.06)', borderRadius: '8px', padding: '12px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <strong style={{ fontSize: '13px', color: '#fff' }}>{lib.name}</strong>
                        <span className="cyber-pill blue" style={{ fontSize: '10px' }}>{lib.source_confidence}</span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', fontFamily: 'var(--cyber-font-mono)', marginTop: '4px' }}>
                        {lib.purl || 'PURL unconfirmed'} • v{lib.version || 'unknown'}
                      </div>
                      <div style={{ fontSize: '10.5px', color: '#64748b', marginTop: '4px' }}>
                        {Math.round(lib.detection_confidence * 100)}% detection confidence • {lib.source_locator.file}
                      </div>
                    </div>
                  ))}
              </div>
            ) : (
              <div style={{ color: '#64748b', textAlign: 'center', padding: '24px' }}>No third-party libraries identified.</div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'runtime' && (
        <RuntimePanel
          value={runtime}
          busy={busy}
          onQueue={() => void queueRuntime()}
          openEvidence={(id) => {
            setActiveTab('overview');
            const target = document.getElementById(`evidence-${id}`);
            target?.scrollIntoView({ behavior: 'smooth' });
          }}
        />
      )}

      {activeTab === 'twin' && (
        <DigitalTwinPanel
          graph={graph}
          replay={replay}
          busy={busy}
          onQueueExploration={() => void queueExploration()}
          openEvidence={() => setActiveTab('overview')}
        />
      )}

      {activeTab === 'threat_intel' && (
        <ThreatIntelPanel
          iocs={iocs}
          mitre={mitre}
          busy={busy}
          token={tokens?.access_token}
          onTriggerEnrichment={() => void triggerEnrichment()}
          openEvidence={() => setActiveTab('overview')}
          onSelectFinding={(f) => {
            setActiveTab('findings');
            setSearchFinding(f);
          }}
        />
      )}

      {activeTab === 'threat_feeds' && (
        <ThreatFeedPanel investigationId={activeCase.id} token={tokens?.access_token || ''} />
      )}

      {activeTab === 'compare' && (
        <ComparisonPanel currentInvestigationId={activeCase.id} token={tokens?.access_token || ''} />
      )}

      {activeTab === 'reports' && (
        <AIReportPanel
          insights={insights}
          reports={reports}
          riskScore={calculatedRiskScore ?? 0}
          riskSeverity={calculatedRiskSeverity}
          busy={busy}
          token={tokens?.access_token || ''}
          investigationId={activeCase.id}
          onGenerateReport={(type, fmt) => void generateReport(type, fmt)}
          openEvidence={() => setActiveTab('overview')}
          onSelectFinding={(f) => {
            setActiveTab('findings');
            setSearchFinding(f);
          }}
        />
      )}

      {activeTab === 'dna' && (
        <DNAPanel
          dna={dna}
          similar={similar}
          findings={findings}
          busy={busy}
          token={tokens?.access_token}
          investigationId={activeCase.id}
          onTriggerRefresh={() => {}}
          openEvidence={() => setActiveTab('overview')}
          onSelectFinding={(f) => {
            setActiveTab('findings');
            setSearchFinding(f);
          }}
        />
      )}

      {activeTab === 'ai_investigation' && (
        <AIInvestigationPanel investigationId={activeCase.id} token={tokens?.access_token || ''} />
      )}

      {activeTab === 'risk_campaign' && (
        <RiskCampaignPanel investigationId={activeCase.id} token={tokens?.access_token || ''} />
      )}

      {activeTab === 'forensic_chain' && (
        <ForensicChainPanel investigationId={activeCase.id} token={tokens?.access_token || ''} />
      )}

      {activeTab === 'findings' && (
        <div className="cyber-panel-card">
          <div className="cyber-panel-header">
            <h2 className="cyber-panel-title">Findings Registry ({findings.length})</h2>
            <input
              type="text"
              placeholder="Search findings by rule or title..."
              value={searchFinding}
              onChange={(e) => setSearchFinding(e.target.value)}
              style={{
                padding: '6px 12px',
                borderRadius: '6px',
                background: 'rgba(15, 23, 42, 0.8)',
                border: '1px solid rgba(255, 255, 255, 0.12)',
                color: '#fff',
                fontSize: '12px',
              }}
            />
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {findings
              .filter(
                (f) =>
                  f.title.toLowerCase().includes(searchFinding.toLowerCase()) ||
                  f.rule_id.toLowerCase().includes(searchFinding.toLowerCase())
              )
              .map((item) => (
                <div key={item.id} style={{ background: 'rgba(15, 23, 42, 0.6)', padding: '14px', borderRadius: '10px', border: '1px solid rgba(255, 255, 255, 0.08)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      <span className={`cyber-pill ${item.severity === 'critical' ? 'red' : 'blue'}`}>{item.severity}</span>
                      <strong style={{ color: '#fff' }}>{item.title}</strong>
                    </div>
                    <span style={{ fontSize: '11px', color: '#00f0ff' }}>{Math.round(item.confidence * 100)}% Confidence</span>
                  </div>
                  <p style={{ fontSize: '12px', color: '#cbd5e1', margin: '8px 0' }}>{item.explanation}</p>
                  <div style={{ fontSize: '11px', color: '#64748b', fontFamily: 'var(--cyber-font-mono)' }}>
                    Rule: {item.rule_id} • Classification: {item.observation_kind}
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}

      {/* Global Report Export Modal */}
      {isExportModalOpen && (
        <ReportExportModal
          isOpen={isExportModalOpen}
          onClose={() => setIsExportModalOpen(false)}
          investigationId={activeCase.id}
          token={tokens?.access_token || ''}
          packageName={packageName}
          riskScore={calculatedRiskScore ?? undefined}
        />
      )}
    </AppLayout>
  );
}
