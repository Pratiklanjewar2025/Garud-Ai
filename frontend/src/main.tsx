import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { apiGet, type EvidencePublic, type Finding, type Investigation, type ObservationKind } from './contracts';
import './design/tokens.css';
import './style.css';
import './styles/cyber-theme.css';
import './core.css';
import { RouterProvider } from './routing/Router';
import { AuthProvider } from './context/AuthContext';
import { CaseProvider } from './context/CaseContext';
import { WatchlistProvider } from './context/WatchlistContext';
import { AppRoutes } from './AppRoutes';

const FIXTURE_ID = '10000000-0000-4000-8000-000000000003';
const kinds: Array<'all' | ObservationKind> = ['all', 'static', 'observed', 'inferred', 'external'];

function SyntheticPreviewApp() {
  const [token, setToken] = useState('');
  const [caseData, setCaseData] = useState<Investigation | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<EvidencePublic[]>([]);
  const [filter, setFilter] = useState<'all' | ObservationKind>('all');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function loadFixture(event: React.FormEvent) {
    event.preventDefault();
    setLoading(true);
    setError('');
    setCaseData(null);
    setSelected(null);
    try {
      const base = `/api/v1/investigations/${FIXTURE_ID}`;
      const [investigation, itemFindings, itemEvidence] = await Promise.all([
        apiGet<Investigation>(base, token),
        apiGet<Finding[]>(`${base}/findings`, token),
        apiGet<EvidencePublic[]>(`${base}/evidence`, token),
      ]);
      setCaseData(investigation);
      setFindings(itemFindings);
      setEvidence(itemEvidence);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to load fixture');
    } finally {
      setLoading(false);
    }
  }

  const visible = findings.filter((finding) =>
    (filter === 'all' || finding.observation_kind === filter) &&
    `${finding.title} ${finding.rule_id}`.toLowerCase().includes(search.toLowerCase()),
  );
  const linked = evidence.filter((item) => selected?.evidence_ids.includes(item.id));

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">◈</span>
          <span>GARUD<span className="brand-ai">-AI</span></span>
        </div>
        <span className="phase-pill">PHASE 00 · CONTRACT PREVIEW</span>
      </header>
      <main>
        <div className="breadcrumbs">Workspace <span>/</span> Synthetic investigation</div>
        <section className="hero">
          <div>
            <div className="eyebrow">EVIDENCE OVER ASSUMPTIONS</div>
            <h1>Investigation contract</h1>
            <p>Inspect a synthetic case through the versioned API. This preview has no real APK, login, analysis, or runtime observations.</p>
          </div>
          <div className="hero-icon" aria-hidden="true">◇<span>G</span></div>
        </section>

        <form className="access-card" onSubmit={loadFixture}>
          <div>
            <strong>Load synthetic case</strong>
            <p>Enter the local preview token from your <code>.env</code>. It stays in this page’s memory.</p>
          </div>
          <label className="token-label">
            Preview token
            <input
              type="password"
              autoComplete="off"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              placeholder="Local mock token"
              required
            />
          </label>
          <button type="submit" disabled={loading}>{loading ? 'Loading…' : 'Load case'}</button>
        </form>

        {error && <div className="notice error" role="alert">{error}</div>}
        {!caseData && !loading && !error && <div className="notice">No case loaded. Load the synthetic fixture to inspect the contract.</div>}
        {loading && <div className="notice" role="status">Loading case and evidence…</div>}

        {caseData && (
          <>
            <section className="status-strip" aria-label="Investigation status">
              <div><span className="metric-label">STATUS</span><strong className="amber">{caseData.status.toUpperCase()}</strong></div>
              <div><span className="metric-label">COVERAGE</span><strong>{caseData.coverage_status.toUpperCase()}</strong></div>
              <div><span className="metric-label">FINDINGS</span><strong>{findings.length}</strong></div>
              <div><span className="metric-label">EVIDENCE RECORDS</span><strong>{evidence.length}</strong></div>
            </section>
            <div className="notice caution">Synthetic records only. Static fixture text is not an APK scan. Dynamic analysis was not run.</div>
            <div className="grid">
              <section className="panel">
                <div className="panel-head"><div><div className="eyebrow">RESULTS</div><h2>Findings</h2></div><span>{visible.length} shown</span></div>
                <div className="filters">
                  <label>Search findings<input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Title or rule ID" /></label>
                  <label>Source type<select value={filter} onChange={(event) => setFilter(event.target.value as typeof filter)}>{kinds.map((kind) => <option key={kind} value={kind}>{kind}</option>)}</select></label>
                </div>
                <div className="finding-list">
                  {visible.length === 0 ? <div className="empty">No findings match these filters.</div> : visible.map((finding) => (
                    <button className={`finding ${selected?.id === finding.id ? 'selected' : ''}`} key={finding.id} onClick={() => setSelected(finding)}>
                      <span className="finding-line"><strong>{finding.title}</strong><span className={`kind ${finding.observation_kind}`}>{finding.observation_kind}</span></span>
                      <span className="finding-meta">{finding.rule_id} · {finding.severity} severity · {Math.round(finding.confidence * 100)}% confidence</span>
                    </button>
                  ))}
                </div>
              </section>
              <aside className="panel inspector" aria-label="Evidence inspector">
                <div className="panel-head"><div><div className="eyebrow">PROVENANCE</div><h2>Evidence inspector</h2></div></div>
                {!selected ? <div className="empty">Select a finding to inspect its source and limitations.</div> : (
                  <>
                    <h3>{selected.title}</h3><p>{selected.explanation}</p>
                    <dl><dt>Source classification</dt><dd>{selected.observation_kind}</dd><dt>Claim status</dt><dd>{selected.status}</dd><dt>Confidence</dt><dd>{Math.round(selected.confidence * 100)}%</dd><dt>Run ID</dt><dd className="mono wrap">{selected.run_id}</dd></dl>
                    <h4>Limitations</h4><ul>{selected.limitations.map((limit) => <li key={limit}>{limit}</li>)}</ul>
                    <h4>Linked evidence</h4>
                    {linked.length === 0 ? <div className="empty small">No linked artifact. Treat this claim as unsupported.</div> : linked.map((item) => (
                      <div className="artifact" key={item.id}>
                        <strong>{item.kind}</strong><span>{item.validation_result} · {item.mime} · {item.byte_length} bytes</span>
                        <span className="mono wrap">SHA-256 {item.sha256}</span>
                        <span>Source: {item.source_tool} · {String(item.source_locator.file ?? 'unknown')} line {String(item.source_locator.line ?? '?')}</span>
                        <span>Custody chain: {item.chain_event_id ? 'linked' : 'not established in Phase 0'}</span>
                      </div>
                    ))}
                  </>
                )}
              </aside>
            </div>
          </>
        )}
      </main>
      <footer>GARUD-AI · Contract schema 1.0.0 · Synthetic preview</footer>
    </div>
  );
}

function RootRouter() {
  // Preserve legacy synthetic contract preview on port 4174
  if (typeof window !== 'undefined' && window.location.port === '4174') {
    return <SyntheticPreviewApp />;
  }

  return (
    <RouterProvider>
      <AuthProvider>
        <CaseProvider>
          <WatchlistProvider>
            <AppRoutes />
          </WatchlistProvider>
        </CaseProvider>
      </AuthProvider>
    </RouterProvider>
  );
}

createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <RootRouter />
  </React.StrictMode>
);
