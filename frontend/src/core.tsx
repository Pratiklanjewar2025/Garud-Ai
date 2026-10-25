import React, { useCallback, useEffect, useRef, useState } from 'react';
import type { AIInsightsView, ApkMetadata, CertificateView, CodeHit, CodeView, ComponentItem, DNAProfileView, EvidencePublic, Finding, Investigation, InvestigationListItem, InvestigationReportView, IOCView, LibraryView, MITREAttackView, ObservationKind, PermissionItem, ResourceView, RuntimeView, SimilarSampleView, StaticView, UIGraphView, UIReplayView } from './contracts';
import RuntimePanel from './RuntimePanel';
import DigitalTwinPanel from './DigitalTwinPanel';
import ThreatIntelPanel from './ThreatIntelPanel';
import AIReportPanel from './AIReportPanel';
import DNAPanel from './DNAPanel';
import { AIInvestigationPanel } from './AIInvestigationPanel';
import { RiskCampaignPanel } from './RiskCampaignPanel';
import { ForensicChainPanel } from './ForensicChainPanel';
import { ThreatFeedPanel } from './ThreatFeedPanel';
import { ComparisonPanel } from './ComparisonPanel';
import { CommandPalette } from './CommandPalette';
import { ReportExportModal } from './ReportExportModal';
import garudLogo from './assets/logo.png';
import './design/tokens.css';
import './core.css';

type Tokens = { access_token: string; refresh_token: string; user?: { email: string } };
type Tab = 'overview' | 'permissions' | 'components' | 'resources' | 'signing' | 'code' | 'evasion' | 'libraries' | 'runtime' | 'twin' | 'threat_intel' | 'threat_feeds' | 'compare' | 'reports' | 'dna' | 'ai_investigation' | 'risk_campaign' | 'forensic_chain' | 'findings';
const tabs: Tab[] = ['overview', 'permissions', 'components', 'resources', 'signing', 'code', 'evasion', 'libraries', 'runtime', 'twin', 'threat_intel', 'threat_feeds', 'compare', 'reports', 'dna', 'ai_investigation', 'risk_campaign', 'forensic_chain', 'findings'];

export default function CoreApp() {
  const [tokens, setTokens] = useState<Tokens | null>(null);
  const tokenRef = useRef<Tokens | null>(null);
  const [email, setEmail] = useState(''); const [password, setPassword] = useState('');
  const [title, setTitle] = useState(''); const [file, setFile] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement | null>(null);
  const [items, setItems] = useState<Investigation[]>([]); const [selected, setSelected] = useState<Investigation | null>(null);
  const [evidence, setEvidence] = useState<EvidencePublic[]>([]); const [findings, setFindings] = useState<Finding[]>([]);
  const [metadata, setMetadata] = useState<StaticView<ApkMetadata> | null>(null);
  const [permissions, setPermissions] = useState<StaticView<PermissionItem[]> | null>(null);
  const [components, setComponents] = useState<StaticView<ComponentItem[]> | null>(null);
  const [certificates, setCertificates] = useState<CertificateView | null>(null);
  const [resources, setResources] = useState<ResourceView | null>(null);
  const [code, setCode] = useState<CodeView | null>(null);
  const [evasion, setEvasion] = useState<StaticView<CodeHit[]> | null>(null);
  const [libraries, setLibraries] = useState<LibraryView | null>(null);
  const [runtime, setRuntime] = useState<RuntimeView | null>(null);
  const [graph, setGraph] = useState<UIGraphView | null>(null); const [replay, setReplay] = useState<UIReplayView | null>(null); const [isExploring, setIsExploring] = useState(false);
  const [iocs, setIocs] = useState<IOCView[]>([]);
  const [mitre, setMitre] = useState<MITREAttackView | null>(null);
  const [insights, setInsights] = useState<AIInsightsView | null>(null);
  const [reports, setReports] = useState<InvestigationReportView[]>([]);
  const [dna, setDna] = useState<DNAProfileView | null>(null);
  const [similar, setSimilar] = useState<SimilarSampleView | null>(null);
  const [events, setEvents] = useState<Array<{ event_id: number; stage: string; status: string }>>([]);
  const [tab, setTab] = useState<Tab>('overview'); const [filter, setFilter] = useState<'all' | ObservationKind>('all');
  const [search, setSearch] = useState(''); const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(''); const [error, setError] = useState('');
  const [exportReason, setExportReason] = useState('');
  const [isCommandPaletteOpen, setIsCommandPaletteOpen] = useState(false);
  const [isExportModalOpen, setIsExportModalOpen] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setIsCommandPaletteOpen(open => !open);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handlePaletteSelectInvestigation = async (id: string) => {
    setIsCommandPaletteOpen(false);
    try {
      const full = await call<Investigation>(`/api/v1/investigations/${id}`);
      setSelected(full);
      setTab('overview');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not select case');
    }
  };

  const handlePaletteNavigateTab = (targetTab: string) => {
    setIsCommandPaletteOpen(false);
    if (tabs.includes(targetTab as Tab)) {
      setTab(targetTab as Tab);
    }
  };

  function keep(value: Tokens | null) { tokenRef.current = value; setTokens(value); }
  const call = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
    const make = (value: string) => fetch(path, { ...init, headers: { ...init.headers, Authorization: `Bearer ${value}`, 'X-Request-ID': crypto.randomUUID() } });
    let response = await make(tokenRef.current?.access_token || '');
    if (response.status === 401 && tokenRef.current?.refresh_token) {
      const refreshed = await fetch('/api/v1/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ refresh_token: tokenRef.current.refresh_token }) });
      if (refreshed.ok) { const next = { ...tokenRef.current, ...(await refreshed.json()).data }; keep(next); response = await make(next.access_token); }
      else keep(null);
    }
    if (!response.ok) { const body = await response.json().catch(() => ({})); throw new Error(body.message || `Request failed (${response.status})`); }
    if (init.headers && 'Accept' in init.headers && init.headers.Accept === 'application/octet-stream') return response.blob() as T;
    return (await response.json()).data as T;
  }, []);
  const refreshList = useCallback(async () => { if (tokenRef.current) setItems(await call<Investigation[]>('/api/v1/investigations?limit=50')); }, [call]);
  useEffect(() => { if (tokens) void refreshList().catch(err => setError(err.message)); }, [tokens?.user?.email, refreshList]);
  useEffect(() => {
    if (!selected || !tokens) return;
    let stopped = false;
    const update = async () => {
      try {
        const path = `/api/v1/investigations/${selected.id}`;
        const [current, artifacts, results, identity, perms, comps, certs, res, codeResult, evasionResult, libraryResult, runtimeResult, graphResult, replayResult, iocsResult, mitreResult, insightsResult, reportsResult, dnaResult, similarResult] = await Promise.all([
          call<Investigation>(path), call<EvidencePublic[]>(`${path}/evidence`), call<Finding[]>(`${path}/findings`),
          call<StaticView<ApkMetadata>>(`${path}/metadata`), call<StaticView<PermissionItem[]>>(`${path}/permissions`),
          call<StaticView<ComponentItem[]>>(`${path}/components`), call<CertificateView>(`${path}/certificates`), call<ResourceView>(`${path}/resources`),
          call<CodeView>(`${path}/code`), call<StaticView<CodeHit[]>>(`${path}/evasion`), call<LibraryView>(`${path}/libraries`), call<RuntimeView>(`${path}/timeline`),
          call<UIGraphView>(`${path}/ui-graph`).catch(() => null),
          selected.latest_run_id ? call<UIReplayView>(`${path}/replay/${selected.latest_run_id}`).catch(() => null) : Promise.resolve(null),
          call<IOCView[]>(`${path}/iocs`).catch(() => []),
          call<MITREAttackView>(`${path}/mitre`).catch(() => null),
          call<AIInsightsView>(`${path}/ai-insights`).catch(() => null),
          call<InvestigationReportView[]>(`${path}/reports`).catch(() => []),
          call<DNAProfileView>(`${path}/dna`).catch(() => null),
          call<SimilarSampleView>(`${path}/similar`).catch(() => null),
        ]);
        if (!stopped) { setSelected(current); setEvidence(artifacts); setFindings(results); setMetadata(identity); setPermissions(perms); setComponents(comps); setCertificates(certs); setResources(res); setCode(codeResult); setEvasion(evasionResult); setLibraries(libraryResult); setRuntime(runtimeResult); setGraph(graphResult); setReplay(replayResult); setIocs(iocsResult); setMitre(mitreResult); setInsights(insightsResult); setReports(reportsResult); setDna(dnaResult); setSimilar(similarResult); setItems(list => list.map(item => item.id === current.id ? current : item)); }
      } catch (caught) { if (!stopped) setError(caught instanceof Error ? caught.message : 'Refresh failed'); }
    };
    void update(); const timer = window.setInterval(update, 5000);
    return () => { stopped = true; window.clearInterval(timer); };
  }, [selected?.id, tokens?.user?.email, call]);
  useEffect(() => {
    if (!selected || !tokens) return;
    const controller = new AbortController();
    const consume = async () => {
      try {
        const response = await fetch(`/api/v1/investigations/${selected.id}/events`, { headers: { Authorization: `Bearer ${tokens.access_token}` }, signal: controller.signal });
        if (!response.ok || !response.body) return;
        const reader = response.body.getReader(); const decoder = new TextDecoder(); let buffer = '';
        while (!controller.signal.aborted) {
          const next = await reader.read(); if (next.done) break;
          buffer += decoder.decode(next.value, { stream: true }); const frames = buffer.split('\n\n'); buffer = frames.pop() || '';
          for (const frame of frames) { const data = frame.split('\n').find(line => line.startsWith('data: ')); if (data) setEvents(list => [...list.slice(-29), JSON.parse(data.slice(6))]); }
        }
      } catch { /* polling remains active */ }
    };
    void consume(); return () => controller.abort();
  }, [selected?.id, tokens?.access_token]);

  async function login(event: React.FormEvent) {
    event.preventDefault(); setBusy(true); setError('');
    try { 
      const response = await fetch('/api/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) });
      let body: any = {};
      try { const text = await response.text(); body = text ? JSON.parse(text) : {}; } catch { body = {}; }
      if (!response.ok) throw new Error(body.message || body.title || `Login failed (${response.status})`);
      keep(body.data); setPassword(''); setMessage('Signed in. Upload an authorized APK to begin.'); 
    }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Login failed'); } finally { setBusy(false); }
  }
  async function upload(event: React.FormEvent) {
    event.preventDefault(); if (!file) return; setBusy(true); setError(''); setMessage('Validating and storing APK…');
    try { const form = new FormData(); form.append('file', file); form.append('title', title || file.name);
      const result = await call<{ investigation_id: string; sha256: string }>('/api/v1/apks', { method: 'POST', body: form, headers: { 'Idempotency-Key': crypto.randomUUID() } });
      setMessage(`Intake, structural and code inspection queued for SHA-256 ${result.sha256}.`); setFile(null); setTitle('');
      if (fileInput.current) fileInput.current.value = ''; await refreshList();
      setSelected(await call<Investigation>(`/api/v1/investigations/${result.investigation_id}`)); setTab('overview'); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Upload failed'); setMessage(''); } finally { setBusy(false); }
  }
  async function queueStatic() {
    if (!selected) return; setBusy(true); setError('');
    try { await call(`/api/v1/investigations/${selected.id}/static`, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } }); setMessage('Static inspection queued.'); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Could not queue scan'); } finally { setBusy(false); }
  }
  async function queueCode() {
    if (!selected) return; setBusy(true); setError('');
    try { await call(`/api/v1/investigations/${selected.id}/code`, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } }); setMessage('Code inspection queued.'); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Could not queue code scan'); } finally { setBusy(false); }
  }
  async function queueExploration() {
    if (!selected) return; setIsExploring(true); setError('');
    try { await call(`/api/v1/investigations/${selected.id}/explorations`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() }, body: JSON.stringify({ strategy: 'model_guided', action_budget: 30 }) }); setMessage('UI exploration queued. Model-guided traversal starting.'); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Could not queue exploration'); } finally { setIsExploring(false); }
  }
  async function queueRuntime() {
    if (!selected) return; setBusy(true); setError('');
    try { await call(`/api/v1/investigations/${selected.id}/dynamic`, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } }); setMessage('Isolated runtime job queued.'); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Could not queue isolated run'); } finally { setBusy(false); }
  }
  async function triggerEnrichment() {
    if (!selected) return; setBusy(true); setError('');
    try { await call(`/api/v1/investigations/${selected.id}/enrich`, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } }); setMessage('Threat intelligence enrichment & ATT&CK mapping queued.'); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Could not queue threat enrichment'); } finally { setBusy(false); }
  }
  async function generateReport(type: 'executive' | 'technical', fmt: 'html' | 'markdown' | 'json' | 'pdf') {
    if (!selected) return; setBusy(true); setError('');
    try {
      const rep = await call<InvestigationReportView>(`/api/v1/investigations/${selected.id}/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ report_type: type, format: fmt }),
      });
      setMessage(`Generated ${type} report '${rep.title}' with risk score ${rep.risk_score}/100.`);
      setReports(prev => [rep, ...prev.filter(r => r.id !== rep.id)]);
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Report generation failed'); } finally { setBusy(false); }
  }
  async function download(item: EvidencePublic) {
    try { const headers: Record<string, string> = { Accept: 'application/octet-stream' };
      if (item.kind === 'static_manifest' || item.kind === 'code_sources') { if (exportReason.trim().length < 8) { setError('Enter a reason of at least 8 characters before exporting sensitive source.'); return; } headers['X-Sensitive-Export-Reason'] = exportReason.trim(); }
      const blob = await call<Blob>(`/api/v1/evidence/${item.id}/download`, { headers }); const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a'); anchor.href = url; anchor.download = `evidence-${item.id}${item.mime === 'application/xml' ? '.xml' : item.mime === 'application/json' ? '.json' : item.mime === 'application/zip' ? '.zip' : '.apk'}`; anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Download failed'); }
  }
  async function logout() { try { await call('/api/v1/auth/logout', { method: 'POST' }); } catch { /* clear local tokens */ } keep(null); setSelected(null); setItems([]); setMessage('Signed out.'); }
  function openEvidence(id: string) { const target = document.getElementById(`evidence-${id}`); const details = target?.parentElement as HTMLDetailsElement | null; if (details) details.open = true; target?.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center' }); }
  const visible = findings.filter(item => (filter === 'all' || item.observation_kind === filter) && `${item.title} ${item.rule_id}`.toLowerCase().includes(search.toLowerCase()));
  const hasStatic = metadata && metadata.status !== 'pending';

  return <div className="app"><header className="topbar">
    <div className="brand" title="GARUD-AI // Autonomous Mobile Malware Investigation & Forensic Triage">
      <img src={garudLogo} alt="GARUD-AI" className="brand-logo" />
    </div>
    {tokens && <div className="topbar-actions">
      <button type="button" className="topbar-btn" onClick={() => setIsCommandPaletteOpen(true)} title="Quick search & commands (Ctrl+K or Cmd+K)"><span className="shortcut-badge">Ctrl+K</span> Quick Search</button>
      {selected && <button type="button" className="topbar-btn" onClick={() => setIsExportModalOpen(true)} title="Export forensic report as PDF, JSON, HTML or Markdown">📄 Export Report (PDF)</button>}
    </div>}
    <span className="phase-pill">PHASE 11 · PREMIUM INVESTIGATION & FORENSIC SUITE</span>
  </header><main>
    <div className="breadcrumbs">Workspace <span>/</span> Investigations {selected && <><span>/</span> {selected.id.slice(0, 8)}</>}</div>
    <section className="hero"><div><div className="eyebrow">EVIDENCE OVER ASSUMPTIONS</div><h1>Investigation workspace</h1><p>Inspect APK structure, code, software inventory and isolated runtime telemetry. Observed behavior appears only when verified runner evidence exists.</p></div><div className="hero-icon" aria-hidden="true">◇<span>G</span></div></section>
    {!tokens ? <form className="access-card" onSubmit={login}><div><strong>Investigator sign in</strong><p>Use an account provisioned by the local operator.</p></div><label className="token-label">Email<input type="email" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)} required /></label><label className="token-label">Password<input type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required /></label><button disabled={busy}>Sign in</button></form> : <><div className="session-line"><span>Signed in as <strong>{tokens.user?.email || email}</strong></span><button type="button" onClick={logout}>Sign out</button></div><form className="access-card" onSubmit={upload}><div><strong>New APK intake</strong><p>Upload creates a private case and bounded structural and code inspection.</p></div><label className="token-label">Case title<input value={title} maxLength={200} onChange={e => setTitle(e.target.value)} placeholder="Optional title" /></label><label className="token-label">Authorized APK<input ref={fileInput} type="file" accept=".apk,application/vnd.android.package-archive" onChange={e => setFile(e.target.files?.[0] || null)} required /></label><button disabled={busy || !file}>{busy ? 'Working…' : 'Upload APK'}</button></form></>}
    {error && <div className="notice error" role="alert">{error}</div>}{message && <div className="notice" role="status">{message}</div>}
    {tokens && <div className="grid"><section className="panel"><div className="panel-head"><div><div className="eyebrow">CASE QUEUE</div><h2>Investigations</h2></div><span>{items.length} loaded</span></div>{items.length ? items.map(item => <button className={`finding ${selected?.id === item.id ? 'selected' : ''}`} key={item.id} onClick={() => { setSelected(item); setEvents([]); setMetadata(null); setPermissions(null); setComponents(null); setResources(null); setCertificates(null); setCode(null); setEvasion(null); setLibraries(null); setRuntime(null); setGraph(null); setReplay(null); setIocs([]); setMitre(null); setInsights(null); setReports([]); setDna(null); setSimilar(null); setFindings([]); setTab('overview'); }}><span className="finding-line"><strong>Case {item.case_id.slice(0, 8)}</strong><span className="kind static">{item.status}</span></span><span className="finding-meta mono">{item.id}</span></button>) : <div className="empty">No cases yet. Upload an APK to begin.</div>}</section><section className="panel inspector"><div className="panel-head"><div><div className="eyebrow">RUN STATUS</div><h2>Evidence inspector</h2></div></div>{selected ? <><div className="artifact"><strong>{selected.status.toUpperCase()} · {selected.coverage_status} coverage</strong><span className="mono wrap">Run {selected.latest_run_id}</span><span>{runtime?.events.length ? 'Verified runner observations are available below. No malware verdict is issued.' : 'Runtime behavior has not been observed for this case; no malware verdict is issued.'}</span>{selected.status === 'partial' && metadata?.status === 'pending' && <button disabled={busy} onClick={() => void queueStatic()}>Run static scan</button>}{selected.status === 'partial' && code?.status === 'skipped' && <button disabled={busy} onClick={() => void queueCode()}>Run code scan</button>}</div><details className="evidence-details"><summary>Evidence artifacts <span>{evidence.length}</span></summary>{evidence.length ? evidence.map(item => <div className="artifact" id={`evidence-${item.id}`} key={item.id}><strong>{item.kind} · {item.validation_result}</strong><span className="mono wrap">SHA-256 {item.sha256}</span><span>{item.byte_length.toLocaleString()} bytes · {item.source_tool} {item.tool_version}</span>{(item.kind === 'static_manifest' || item.kind === 'code_sources') && <label className="export-label">Reason for sensitive source export<input value={exportReason} maxLength={200} onChange={e => setExportReason(e.target.value)} placeholder="State your authorized purpose" /></label>}<button onClick={() => void download(item)}>Download scoped artifact</button></div>) : <div className="empty small">No verified evidence yet.</div>}</details><details className="evidence-details"><summary>Progress events <span>{events.length}</span></summary>{events.length ? events.map((item, index) => <div className="event" key={`${item.event_id}-${index}`}>{item.stage}: {item.status}</div>) : <div className="empty small">Waiting for events. Status refreshes automatically.</div>}</details></> : <div className="empty">Select an investigation to see provenance and progress.</div>}</section></div>}
    {tokens && selected && <section className="panel static-panel"><div className="panel-head"><div><div className="eyebrow">INVESTIGATION EVIDENCE</div><h2>{hasStatic && metadata?.items?.label ? metadata.items.label : 'Static analysis'}</h2></div><span className={`kind ${metadata?.status === 'completed' ? 'observed' : 'inferred'}`}>{metadata?.status || 'loading'}</span></div><div className="tab-list" role="tablist" aria-label="Investigation evidence sections">{tabs.map(key => <button type="button" role="tab" aria-selected={tab === key} className={tab === key ? 'active' : ''} key={key} onClick={() => setTab(key)}>{key === 'twin' ? 'Digital Twin' : key === 'threat_intel' ? 'Threat Intel & ATT&CK' : key === 'threat_feeds' ? 'Threat Feeds & Memory' : key === 'compare' ? 'Specimen Comparison' : key === 'reports' ? 'AI Reports & Risk' : key === 'dna' ? 'Malware DNA & Memory' : key === 'ai_investigation' ? 'AI Investigation & Attribution' : key === 'risk_campaign' ? 'Risk & Campaign Radar' : key === 'forensic_chain' ? 'Forensic Chain & Coverage' : (key[0].toUpperCase() + key.slice(1))}</button>)}</div>
      {tab === 'overview' && (!metadata || metadata.status === 'pending') && <div className="empty" role="status">Static scan is queued or in progress. Results will appear automatically.</div>}
      {tab === 'overview' && metadata?.status === 'failed' && <div className="notice error inside" role="alert">Static inspection failed. Intake evidence remains available. {metadata.reason}</div>}
      {(hasStatic || tab === 'threat_feeds' || tab === 'compare' || tab === 'forensic_chain' || tab === 'risk_campaign' || tab === 'ai_investigation') && <div className="static-body">
        {tab === 'overview' && <><div className="stat-grid"><div><span>Package</span><strong className="mono wrap">{metadata?.items?.package_name || 'Unavailable'}</strong></div><div><span>Version</span><strong>{metadata?.items?.version_name || 'Unavailable'}</strong></div><div><span>SDK</span><strong>{metadata?.items?.min_sdk || '?'} → {metadata?.items?.target_sdk || '?'}</strong></div><div><span>APK size</span><strong>{metadata?.items?.size_bytes?.toLocaleString() || '—'} bytes</strong></div></div><div className="static-note">Debuggable: {metadata?.items?.debuggable ? 'yes' : 'no'} · Cleartext policy: {metadata?.items?.uses_cleartext_traffic ?? 'not declared'} · Scanner: {metadata?.items?.tool_version || 'unavailable'}</div>{(metadata?.gaps?.length || 0) > 0 && <div className="coverage"><strong>Coverage and limitations</strong><ul>{metadata?.gaps?.slice(0, 12).map((gap, index) => <li key={index}>{gap}</li>)}</ul></div>}</>}
        {tab === 'permissions' && (permissions?.items?.length ? <div className="record-list">{permissions.items.map((item, index) => <div className="record" key={`${item.name}-${index}`}><span className="kind static">{item.category}</span><strong className="mono wrap">{item.name}</strong><small>{item.sensitive ? 'Sensitive capability' : 'Declared permission'} · Manifest line {item.source.line}</small></div>)}</div> : <div className="empty">No permissions were decoded. Check coverage notes before interpreting this as absence.</div>)}
        {tab === 'components' && (components?.items?.length ? <div className="record-list">{components.items.map((item, index) => <div className="record" key={`${item.kind}-${item.name}-${index}`}><span className={`kind ${item.exported ? 'inferred' : 'static'}`}>{item.kind} · {item.exported === null ? 'unknown export' : item.exported ? 'exported' : 'internal'}</span><strong className="mono wrap">{item.name}</strong><small>Manifest line {item.source.line} · {item.intent_filters.length} intent filters · Permission {item.permission || 'none declared'}</small></div>)}</div> : <div className="empty">No components were decoded.</div>)}
        {tab === 'resources' && <><div className="static-note">{resources?.items?.branding_review || 'Resource review pending.'} URLs show host only; credential values remain redacted.</div><h3>Indicators</h3>{resources?.indicators?.length ? <div className="record-list">{resources.indicators.slice(0, 100).map((item, index) => <div className="record" key={`${item.value_sha256}-${index}`}><span className="kind static">{item.kind}</span><strong className="mono wrap">{item.display}</strong><small className="mono wrap">{item.source.file}:{item.source.line ?? item.source.offset} · SHA-256 {item.value_sha256}</small></div>)}</div> : <div className="empty">No indicators found in inspected resources.</div>}<details className="evidence-details"><summary>Inspected files <span>{resources?.items?.files?.length || 0}</span></summary><div className="record-list">{resources?.items?.files?.map((item, index) => <div className="record" key={`${item.path}-${index}`}><strong className="mono wrap">{item.path}</strong><small className="mono wrap">{item.bytes} bytes · SHA-256 {item.sha256}</small></div>)}</div></details></>}
        {tab === 'resources' && <div className="static-note"><strong>Resource review cues</strong><p>{resources?.items?.network_security?.length || 0} network security configs decoded · {resources?.items?.permission_rationale_candidates?.length || 0} permission rationale candidates · {resources?.items?.branding_cues?.length || 0} brand terms for manual review.</p>{resources?.items?.network_security?.map((config, index) => <div key={`${config.file}-${index}`} className="mono wrap">{config.file}: cleartext flags {config.cleartext_flags.join(', ') || 'none'}; trust anchors {config.trust_anchors.join(', ') || 'none'}; debug overrides {config.debug_overrides ? 'yes' : 'no'}</div>)}</div>}
        {tab === 'signing' && <><div className={`verification ${certificates?.verification?.status === 'valid' ? 'valid' : 'caution'}`}><strong>Signature verification: {certificates?.verification?.status || 'unknown'}</strong><span>{certificates?.verification?.reason || 'Checked with apksigner.'}</span><span>{certificates?.verification?.lineage || 'Signing lineage may be unavailable.'}</span></div><div className="scheme-list">{Object.entries(certificates?.verification?.schemes || {}).map(([scheme, enabled]) => <span className="kind static" key={scheme}>{scheme}: {enabled ? 'verified' : 'not verified'}</span>)}</div>{certificates?.items?.length ? certificates.items.map(cert => <div className="record" key={cert.id}><strong className="mono wrap">SHA-256 {cert.fingerprint_sha256}</strong><small>Subject: {cert.subject || 'unavailable'}</small><small>Issuer: {cert.issuer || 'unavailable'}</small><small>Validity: {cert.valid_from || '?'} → {cert.valid_until || '?'}</small></div>) : <div className="empty">No verified signer certificate details available.</div>}</>}
        {tab === 'code' && <><div className="code-status"><strong>Code analysis: {code?.status || 'loading'}</strong><span>Static API references indicate capability. No execution has been observed.</span></div>{code?.status === 'skipped' && <button className="phase-action" disabled={busy} onClick={() => void queueCode()}>Run code scan</button>}{Object.entries(code?.decompilers || {}).map(([name, state]) => <div className="static-note" key={name}><strong>{name.toUpperCase()} {state.version}: {state.status}</strong><span> · {state.seconds}s {state.reason || ''}</span></div>)}{code?.gaps?.length ? <div className="coverage"><strong>Code coverage gaps</strong><ul>{code.gaps.map((gap, index) => <li key={index}>{gap}</li>)}</ul></div> : null}{code?.items?.length ? <div className="record-list code-records">{code.items.map((item, index) => <div className="record" key={`${item.rule_id}-${item.source.file}-${index}`}><span className={`severity ${item.severity}`}>{item.severity}</span><strong>{item.title}</strong><small>{item.explanation}</small><small className="mono wrap">{item.source.file}:{item.source.line} · {Math.round(item.confidence * 100)}% confidence</small></div>)}</div> : <div className="empty" role="status">No code rule hits available. Check decompiler status and coverage before interpreting absence.</div>}</>}
        {tab === 'evasion' && <><div className="static-note">These are static evasion and loading indicators. They do not prove behavior at runtime.</div>{evasion?.items?.length ? <div className="record-list code-records">{evasion.items.map((item, index) => <div className="record" key={`${item.rule_id}-${item.source.file}-${index}`}><span className={`severity ${item.severity}`}>{item.severity}</span><strong>{item.title}</strong><small>{item.explanation}</small><small className="mono wrap">{item.source.file}:{item.source.line}</small></div>)}</div> : <div className="empty" role="status">No evasion indicators available. Status: {evasion?.status || 'loading'}.</div>}{evasion?.gaps?.length ? <div className="coverage"><strong>Coverage gaps</strong><ul>{evasion.gaps.map((gap, index) => <li key={index}>{gap}</li>)}</ul></div> : null}</>}
        {tab === 'libraries' && <><div className="static-note">Inventory: {libraries?.status || 'loading'} · Vulnerability matching: {libraries?.vulnerability_status || 'not run'}. Candidate namespaces and native filenames do not establish a version or license.</div>{libraries?.gaps?.length ? <div className="coverage"><strong>Coverage gaps</strong><ul>{libraries.gaps.map((gap, index) => <li key={index}>{gap}</li>)}</ul></div> : null}<h3>Software inventory</h3>{libraries?.items?.length ? <div className="record-list">{libraries.items.map(item => <div className="record" key={item.id}><span className="kind static">{item.source_confidence}</span><strong>{item.name}</strong><small className="mono wrap">{item.purl || 'PURL unconfirmed'} · version {item.version || 'unknown'} · license {item.license || 'unknown'}</small><small>{Math.round(item.detection_confidence * 100)}% confidence · {item.source_locator.file}</small></div>)}</div> : <div className="empty">No third-party library candidates were identified.</div>}<h3>Native libraries</h3>{libraries?.native_libraries?.length ? <div className="record-list">{libraries.native_libraries.map((item, index) => <div className="record" key={`${item.path}-${index}`}><strong className="mono wrap">{item.path}</strong><small>{item.machine} · {item.bits} bit · {item.bytes.toLocaleString()} bytes</small><small className="mono wrap">SHA-256 {item.sha256}</small><small>Review imports: {item.suspicious_imports.join(', ') || 'none in rule set'}</small></div>)}</div> : <div className="empty">No native libraries parsed.</div>}<h3>Vetted advisories</h3>{libraries?.vulnerabilities?.length ? libraries.vulnerabilities.map(item => <div className="record" key={`${item.library}-${item.vuln_id}`}><strong>{item.vuln_id}</strong><small>{item.library} · exact version {item.version}</small><a href={item.source_url} target="_blank" rel="noopener noreferrer">Open OSV advisory</a></div>) : <div className="empty">No verified advisory matches available. This is not a vulnerability-free verdict.</div>}</>}
        {tab === 'runtime' && <RuntimePanel value={runtime} busy={busy} onQueue={() => void queueRuntime()} openEvidence={openEvidence} />}
        {tab === 'twin' && <DigitalTwinPanel graph={graph} replay={replay} busy={busy || isExploring} onQueueExploration={() => void queueExploration()} openEvidence={openEvidence} />}
        {tab === 'threat_intel' && <ThreatIntelPanel iocs={iocs} mitre={mitre} busy={busy} token={tokens.access_token} onTriggerEnrichment={() => void triggerEnrichment()} openEvidence={openEvidence} onSelectFinding={fid => { setTab('findings'); setSearch(fid); }} />}
        {tab === 'threat_feeds' && <ThreatFeedPanel investigationId={selected.id} token={tokens.access_token} />}
        {tab === 'compare' && <ComparisonPanel currentInvestigationId={selected.id} token={tokens.access_token} />}
        {tab === 'reports' && <AIReportPanel insights={insights} reports={reports} riskScore={reports[0]?.risk_score ?? (mitre?.techniques.length ? 75 : 15)} riskSeverity={reports[0]?.risk_severity ?? (mitre?.techniques.length ? 'high' : 'low')} busy={busy} token={tokens.access_token} investigationId={selected.id} onGenerateReport={(type, fmt) => void generateReport(type, fmt)} openEvidence={openEvidence} onSelectFinding={fid => { setTab('findings'); setSearch(fid); }} />}
        {tab === 'dna' && <DNAPanel dna={dna} similar={similar} findings={findings} busy={busy} token={tokens.access_token} investigationId={selected.id} onTriggerRefresh={() => { setDna(null); setSimilar(null); }} openEvidence={openEvidence} onSelectFinding={fid => { setTab('findings'); setSearch(fid); }} />}
        {tab === 'ai_investigation' && <AIInvestigationPanel investigationId={selected.id} token={tokens.access_token} />}
        {tab === 'risk_campaign' && <RiskCampaignPanel investigationId={selected.id} token={tokens.access_token} />}
        {tab === 'forensic_chain' && <ForensicChainPanel investigationId={selected.id} token={tokens.access_token} />}
        {tab === 'findings' && <><div className="filters"><label>Search findings<input type="search" value={search} onChange={e => setSearch(e.target.value)} /></label><label>Source type<select value={filter} onChange={e => setFilter(e.target.value as typeof filter)}>{(['all', 'static', 'observed', 'inferred', 'external'] as const).map(kind => <option key={kind}>{kind}</option>)}</select></label></div><div className="result-count">{visible.length} of {findings.length} evidence-linked findings · observed records require runner evidence</div>{visible.length ? visible.map(item => <article className="result-card" key={item.id}><div><span className="kind static">{item.observation_kind}</span><span className={`severity ${item.severity}`}>{item.severity}</span><span className="confidence">{Math.round(Number(item.confidence) * 100)}% confidence</span></div><h3>{item.title}</h3><p>{item.explanation}</p><small>{item.source_locator?.file || 'Source unavailable'}{item.source_locator?.line ? `:${item.source_locator.line}` : ''} · {item.rule_id}</small><small>Limitations: {item.limitations.join(' ')}</small>{item.evidence_ids.map(id => <button type="button" className="evidence-link" key={id} onClick={() => openEvidence(id)}>View evidence {id.slice(0, 8)}</button>)}</article>) : <div className="empty">No matching static findings. This is not a clean verdict.</div>}</>}
      </div>}
    </section>}
    {tokens && <>
      <CommandPalette
        isOpen={isCommandPaletteOpen}
        onClose={() => setIsCommandPaletteOpen(false)}
        token={tokens.access_token}
        onSelectInvestigation={handlePaletteSelectInvestigation}
        onSelectTab={handlePaletteNavigateTab}
        onOpenUpload={() => {
          setIsCommandPaletteOpen(false);
          fileInput.current?.scrollIntoView({ behavior: 'smooth' });
        }}
        onOpenReportModal={() => {
          setIsCommandPaletteOpen(false);
          setIsExportModalOpen(true);
        }}
      />
      {selected && <ReportExportModal
        isOpen={isExportModalOpen}
        onClose={() => setIsExportModalOpen(false)}
        investigationId={selected.id}
        token={tokens.access_token}
        packageName={metadata?.items?.package_name || 'Specimen'}
        riskScore={reports[0]?.risk_score ?? (mitre?.techniques.length ? 75 : 15)}
      />}
    </>}
  </main><footer>GARUD-AI · Contract schema 1.0.0 · Authorized evidence analysis</footer></div>;
}
