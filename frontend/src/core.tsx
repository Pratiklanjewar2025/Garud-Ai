import React, { useCallback, useEffect, useRef, useState } from 'react';
import type { EvidencePublic, Finding, Investigation, ObservationKind } from './contracts';
import './core.css';

type Tokens = { access_token: string; refresh_token: string; user?: { email: string } };
type UploadResult = { investigation_id: string; sha256: string };

export default function CoreApp() {
  const [tokens, setTokens] = useState<Tokens | null>(null);
  const tokenRef = useRef<Tokens | null>(null);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [title, setTitle] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement | null>(null);
  const [items, setItems] = useState<Investigation[]>([]);
  const [selected, setSelected] = useState<Investigation | null>(null);
  const [evidence, setEvidence] = useState<EvidencePublic[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [events, setEvents] = useState<Array<{ id: number; stage: string; status: string }>>([]);
  const [filter, setFilter] = useState<'all' | ObservationKind>('all');
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  function keep(value: Tokens | null) { tokenRef.current = value; setTokens(value); }
  const call = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
    const make = (value: string) => fetch(path, { ...init, headers: { ...init.headers, Authorization: `Bearer ${value}`, 'X-Request-ID': crypto.randomUUID() } });
    let response = await make(tokenRef.current?.access_token || '');
    if (response.status === 401 && tokenRef.current?.refresh_token) {
      const refreshed = await fetch('/api/v1/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ refresh_token: tokenRef.current.refresh_token }) });
      if (refreshed.ok) {
        const next = { ...tokenRef.current, ...(await refreshed.json()).data };
        keep(next); response = await make(next.access_token);
      } else keep(null);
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
        const [current, artifacts, results] = await Promise.all([call<Investigation>(path), call<EvidencePublic[]>(`${path}/evidence`), call<Finding[]>(`${path}/findings`)]);
        if (!stopped) { setSelected(current); setEvidence(artifacts); setFindings(results); setItems(list => list.map(item => item.id === current.id ? current : item)); }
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
          buffer += decoder.decode(next.value, { stream: true });
          const frames = buffer.split('\n\n'); buffer = frames.pop() || '';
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
      const body = await response.json(); if (!response.ok) throw new Error(body.message || 'Login failed');
      keep(body.data); setPassword(''); setMessage('Signed in. Upload an authorized APK to start intake.');
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Login failed'); }
    finally { setBusy(false); }
  }
  async function upload(event: React.FormEvent) {
    event.preventDefault(); if (!file) return; setBusy(true); setError(''); setMessage('Validating and storing APK…');
    try {
      const form = new FormData(); form.append('file', file); form.append('title', title || file.name);
      const result = await call<UploadResult>('/api/v1/apks', { method: 'POST', body: form, headers: { 'Idempotency-Key': crypto.randomUUID() } });
      setMessage(`Queued intake for SHA-256 ${result.sha256}.`); setFile(null); setTitle('');
      if (fileInput.current) fileInput.current.value = '';
      await refreshList(); setSelected(await call<Investigation>(`/api/v1/investigations/${result.investigation_id}`));
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Upload failed'); setMessage(''); }
    finally { setBusy(false); }
  }
  async function download(item: EvidencePublic) {
    try {
      const blob = await call<Blob>(`/api/v1/evidence/${item.id}/download`, { headers: { Accept: 'application/octet-stream' } });
      const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = `evidence-${item.id}.apk`; anchor.click(); URL.revokeObjectURL(url);
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Download failed'); }
  }
  async function logout() { try { await call('/api/v1/auth/logout', { method: 'POST' }); } catch { /* clear local tokens */ } keep(null); setSelected(null); setItems([]); setMessage('Signed out.'); }
  const visible = findings.filter(item => (filter === 'all' || item.observation_kind === filter) && `${item.title} ${item.rule_id}`.toLowerCase().includes(search.toLowerCase()));
  return <div className="app"><header className="topbar"><div className="brand"><span className="brand-mark">◈</span><span>GARUD<span className="brand-ai">-AI</span></span></div><span className="phase-pill">PHASE 01 · SECURE INTAKE</span></header><main>
    <div className="breadcrumbs">Workspace <span>/</span> Investigations</div><section className="hero"><div><div className="eyebrow">EVIDENCE OVER ASSUMPTIONS</div><h1>Investigation workspace</h1><p>Register an authorized APK, track verified intake, and inspect its evidence. Static and dynamic analysis are not available in this phase.</p></div><div className="hero-icon" aria-hidden="true">◇<span>G</span></div></section>
    {!tokens ? <form className="access-card" onSubmit={login}><div><strong>Investigator sign in</strong><p>Use an account provisioned by the local operator.</p></div><label className="token-label">Email<input type="email" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)} required /></label><label className="token-label">Password<input type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required /></label><button disabled={busy}>Sign in</button></form> : <><div className="session-line"><span>Signed in as <strong>{tokens.user?.email || email}</strong></span><button type="button" onClick={logout}>Sign out</button></div><form className="access-card" onSubmit={upload}><div><strong>New APK intake</strong><p>ZIP structure and integrity are checked. Upload creates a private case and queued run.</p></div><label className="token-label">Case title<input value={title} maxLength={200} onChange={e => setTitle(e.target.value)} placeholder="Optional title" /></label><label className="token-label">Authorized APK<input ref={fileInput} type="file" accept=".apk,application/vnd.android.package-archive" onChange={e => setFile(e.target.files?.[0] || null)} required /></label><button disabled={busy || !file}>{busy ? 'Working…' : 'Upload APK'}</button></form></>}
    {error && <div className="notice error" role="alert">{error}</div>}{message && <div className="notice" role="status">{message}</div>}
    {tokens && <div className="grid"><section className="panel"><div className="panel-head"><div><div className="eyebrow">CASE QUEUE</div><h2>Investigations</h2></div><span>{items.length} loaded</span></div>{items.length ? items.map(item => <button className={`finding ${selected?.id === item.id ? 'selected' : ''}`} key={item.id} onClick={() => { setSelected(item); setEvents([]); }}><span className="finding-line"><strong>Case {item.case_id.slice(0, 8)}</strong><span className="kind static">{item.status}</span></span><span className="finding-meta mono">{item.id}</span></button>) : <div className="empty">No cases yet. Upload an APK to begin.</div>}</section><section className="panel inspector"><div className="panel-head"><div><div className="eyebrow">INTAKE STATUS</div><h2>Evidence inspector</h2></div></div>{selected ? <><div className="artifact"><strong>{selected.status.toUpperCase()} · {selected.coverage_status} coverage</strong><span className="mono wrap">Run {selected.latest_run_id}</span><span>Intake confirms file identity only. No malware verdict is available.</span></div><h4>Evidence</h4>{evidence.length ? evidence.map(item => <div className="artifact" key={item.id}><strong>{item.kind} · {item.validation_result}</strong><span className="mono wrap">SHA-256 {item.sha256}</span><span>{item.byte_length} bytes · {item.source_tool} {item.tool_version}</span><button onClick={() => void download(item)}>Download scoped artifact</button></div>) : <div className="empty small">No verified evidence yet.</div>}<h4>Progress</h4>{events.length ? events.map((item, index) => <div className="event" key={`${item.id}-${index}`}>{item.stage}: {item.status}</div>) : <div className="empty small">Waiting for intake events. Status also refreshes automatically.</div>}</> : <div className="empty">Select an investigation to see provenance and progress.</div>}</section></div>}
    {tokens && selected && <section className="panel results"><div className="panel-head"><div><div className="eyebrow">RESULTS</div><h2>Findings</h2></div><span>{visible.length} shown</span></div><div className="filters"><label>Search findings<input type="search" value={search} onChange={e => setSearch(e.target.value)} /></label><label>Source type<select value={filter} onChange={e => setFilter(e.target.value as typeof filter)}>{(['all', 'static', 'observed', 'inferred', 'external'] as const).map(kind => <option key={kind}>{kind}</option>)}</select></label></div><div className="empty">{visible.length ? visible.map(item => <p key={item.id}>{item.title}</p>) : 'No findings from intake. Static and dynamic analysis have not run.'}</div></section>}
  </main><footer>GARUD-AI · Contract schema 1.0.0 · Authorized APK intake</footer></div>;
}
