import React, { useState } from 'react';
import { useCase } from '../context/CaseContext';
import { useAuth } from '../context/AuthContext';
import { useWatchlist } from '../context/WatchlistContext';
import { useRouter, Link } from '../routing/Router';
import { AppLayout } from '../components/layout/AppLayout';
import {
  AndroidIcon,
  BiohazardIcon,
  SparklineSvg,
  ShieldCheckIcon,
} from '../components/common/CyberIcons';
import { PipelineGraph } from '../components/common/PipelineGraph';

export function DashboardPage() {
  const { items, metrics, selected, setSelected, events, reports } = useCase();
  const { user } = useAuth();
  const { navigate } = useRouter();
  const { isWatchlisted, toggleWatchlist, watchlistCount } = useWatchlist();
  const [viewFilter, setViewFilter] = useState<'all' | 'watchlist'>('all');

  const displayedItems = viewFilter === 'watchlist'
    ? items.filter((item) => isWatchlisted(item.id))
    : items;

  const handleRowClick = (item: any) => {
    setSelected(item);
    navigate(`/cases/${item.id}`);
  };

  // Stage progress calculations for active analysis
  const getStageProgress = (status: string) => {
    switch (status) {
      case 'intake':
        return { step: '1 / 7', percent: 15, label: 'Intake & Cryptographic Validation' };
      case 'dynamic':
        return { step: '2 / 7', percent: 30, label: 'Runtime Dynamic Sandboxing Agent' };
      case 'static':
        return { step: '3 / 7', percent: 45, label: 'Static Decompilation & Structure' };
      case 'correlation':
        return { step: '4 / 7', percent: 60, label: 'Threat Intel & ATT&CK Correlation' };
      case 'scored':
        return { step: '5 / 7', percent: 80, label: 'AI Risk Attribution & Reasoning' };
      case 'reported':
      case 'completed':
        return { step: '7 / 7', percent: 100, label: 'Investigation 100% Complete & Certified' };
      default:
        return selected?.coverage_status === 'complete' || reports.length > 0
          ? { step: '7 / 7', percent: 100, label: 'Investigation 100% Complete & Certified' }
          : { step: '3 / 7', percent: 45, label: 'Pipeline Analysis Active' };
    }
  };

  const activeProgress = getStageProgress(selected?.status || 'partial');

  return (
    <AppLayout>
      {/* Welcome Banner */}
      <div className="cyber-welcome-header">
        <div className="cyber-welcome-sub">Welcome back, {user.name}</div>
        <h1 className="cyber-welcome-title">
          Your Investigations, <span className="glow-cyan">Supercharged.</span>
        </h1>
        <p className="cyber-welcome-desc">
          Live APK telemetry, static decompilation, pgvector behavioral DNA, and MITRE ATT&CK Mobile correlation.
        </p>
      </div>

      {/* 4 Live Stat Cards (Directly Bound to PostgreSQL Database) */}
      <div className="cyber-stat-grid">
        {/* Total Investigations */}
        <div className="cyber-stat-card">
          <div className="cyber-stat-header">
            <div className="cyber-stat-icon-wrap cyan">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z" />
              </svg>
            </div>
            <div>
              <span className="cyber-stat-count">{metrics.totalInvestigations}</span>
              <span className="cyber-stat-label">Total Investigations</span>
            </div>
          </div>
          <div className="cyber-stat-footer">
            <span className="cyber-stat-diff positive">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="18 15 12 9 6 15" />
              </svg>
              Live <span className="cyber-stat-sublabel">PostgreSQL cases</span>
            </span>
            <SparklineSvg data={[1, 3, 5, 8, 12, metrics.totalInvestigations || 1]} color="#00f0ff" />
          </div>
        </div>

        {/* Malware Identified */}
        <div className="cyber-stat-card">
          <div className="cyber-stat-header">
            <div className="cyber-stat-icon-wrap red">
              <BiohazardIcon size={20} />
            </div>
            <div>
              <span className="cyber-stat-count">{metrics.malwareIdentified}</span>
              <span className="cyber-stat-label">Threats Identified</span>
            </div>
          </div>
          <div className="cyber-stat-footer">
            <span className="cyber-stat-diff" style={{ color: '#f87171' }}>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="18 15 12 9 6 15" />
              </svg>
              Confirmed <span className="cyber-stat-sublabel">threat verdicts</span>
            </span>
            <SparklineSvg data={[0, 1, 2, 4, metrics.malwareIdentified || 0]} color="#ef4444" />
          </div>
        </div>

        {/* Active Cases */}
        <div className="cyber-stat-card">
          <div className="cyber-stat-header">
            <div className="cyber-stat-icon-wrap blue">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="18" cy="5" r="3" />
                <circle cx="6" cy="12" r="3" />
                <circle cx="18" cy="19" r="3" />
                <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
                <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
              </svg>
            </div>
            <div>
              <span className="cyber-stat-count">{metrics.activeCases}</span>
              <span className="cyber-stat-label">Active Queue</span>
            </div>
          </div>
          <div className="cyber-stat-footer">
            <span className="cyber-stat-diff positive">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="18 15 12 9 6 15" />
              </svg>
              In Queue <span className="cyber-stat-sublabel">workers processing</span>
            </span>
            <SparklineSvg data={[0, 1, 2, 3, metrics.activeCases || 1]} color="#38bdf8" />
          </div>
        </div>

        {/* Reports Generated */}
        <div className="cyber-stat-card">
          <div className="cyber-stat-header">
            <div className="cyber-stat-icon-wrap purple">
              <ShieldCheckIcon size={20} />
            </div>
            <div>
              <span className="cyber-stat-count">{metrics.reportsGenerated}</span>
              <span className="cyber-stat-label">Reports Generated</span>
            </div>
          </div>
          <div className="cyber-stat-footer">
            <span className="cyber-stat-diff" style={{ color: '#c084fc' }}>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="18 15 12 9 6 15" />
              </svg>
              Signed <span className="cyber-stat-sublabel">forensic dossiers</span>
            </span>
            <SparklineSvg data={[0, 1, 1, 2, metrics.reportsGenerated || 0]} color="#a855f7" />
          </div>
        </div>
      </div>

      {/* Split Main Content */}
      <div className="cyber-dashboard-layout">
        {/* Left Column: Real Recent Investigations + Pipeline Flow */}
        <div>
          {/* Recent Investigations Table (Live Server Data) */}
          <div className="cyber-panel-card">
            <div className="cyber-panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                <h2 className="cyber-panel-title">Recent Investigations</h2>
                <div style={{ display: 'flex', gap: '6px', background: 'rgba(0, 0, 0, 0.3)', padding: '2px', borderRadius: '6px' }}>
                  <button
                    type="button"
                    onClick={() => setViewFilter('all')}
                    style={{
                      background: viewFilter === 'all' ? 'rgba(0, 240, 255, 0.15)' : 'transparent',
                      color: viewFilter === 'all' ? '#00f0ff' : '#94a3b8',
                      border: viewFilter === 'all' ? '1px solid rgba(0, 240, 255, 0.3)' : '1px solid transparent',
                      borderRadius: '4px',
                      padding: '3px 8px',
                      fontSize: '11px',
                      fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    All ({items.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewFilter('watchlist')}
                    style={{
                      background: viewFilter === 'watchlist' ? 'rgba(251, 191, 36, 0.15)' : 'transparent',
                      color: viewFilter === 'watchlist' ? '#fbbf24' : '#94a3b8',
                      border: viewFilter === 'watchlist' ? '1px solid rgba(251, 191, 36, 0.3)' : '1px solid transparent',
                      borderRadius: '4px',
                      padding: '3px 8px',
                      fontSize: '11px',
                      fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    ★ Watchlist ({watchlistCount})
                  </button>
                </div>
              </div>
              <Link to="/cases" className="cyber-link-viewall">
                View All ({items.length}) →
              </Link>
            </div>

            {displayedItems.length === 0 ? (
              <div style={{ textAlign: 'center', padding: '36px', color: '#64748b' }}>
                <p>
                  {viewFilter === 'watchlist'
                    ? 'No investigations in your watchlist yet. Star any case to track it here.'
                    : 'No investigations found in database yet.'}
                </p>
                <Link to="/cases/new" className="cyber-btn-primary" style={{ marginTop: '8px', display: 'inline-flex' }}>
                  + Upload APK Specimen
                </Link>
              </div>
            ) : (
              <table className="cyber-table">
                <thead>
                  <tr>
                    <th style={{ width: '40px' }}>#</th>
                    <th>Case ID</th>
                    <th>Status</th>
                    <th>Coverage</th>
                    <th>Created At</th>
                    <th>Analyst</th>
                    <th style={{ width: '30px' }}>★</th>
                  </tr>
                </thead>
                <tbody>
                  {displayedItems.slice(0, 6).map((item, index) => {
                    const isCritical = item.status === 'failed' || item.coverage_status === 'partial';
                    const isDone = item.status === 'reported' || item.status === 'scored';
                    const pillColor = isDone ? 'green' : isCritical ? 'red' : 'blue';
                    const isStarred = isWatchlisted(item.id);

                    return (
                      <tr
                        key={item.id}
                        className="cyber-table-row"
                        onClick={() => handleRowClick(item)}
                        title={`Open investigation ${item.id}`}
                      >
                        <td style={{ color: '#64748b' }}>{index + 1}</td>
                        <td>
                          <div className="cyber-sample-cell">
                            <AndroidIcon className="cyber-android-icon" />
                            <div>
                              <div style={{ color: '#ffffff', fontFamily: 'var(--cyber-font-mono)', fontWeight: 600 }}>
                                Case {item.case_id.slice(0, 8)}
                              </div>
                              <div style={{ fontSize: '11px', color: '#64748b', fontFamily: 'var(--cyber-font-mono)' }}>
                                {item.id.slice(0, 14)}...
                              </div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className={`cyber-pill ${pillColor}`}>
                            {item.status.toUpperCase()}
                          </span>
                        </td>
                        <td>
                          <span style={{ fontSize: '12px', color: '#94a3b8', textTransform: 'capitalize' }}>
                            {item.coverage_status.replaceAll('_', ' ')}
                          </span>
                        </td>
                        <td style={{ color: '#94a3b8', fontSize: '12px' }}>
                          {item.created_at ? new Date(item.created_at).toLocaleDateString() : 'Today'}
                        </td>
                        <td style={{ color: '#cbd5e1', fontSize: '12px' }}>
                          {user?.name || 'Investigator'}
                        </td>
                        <td>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              toggleWatchlist(item.id);
                            }}
                            style={{
                              background: 'transparent',
                              border: 'none',
                              color: isStarred ? '#fbbf24' : '#475569',
                              cursor: 'pointer',
                              fontSize: '14px',
                            }}
                            title={isStarred ? 'Remove from watchlist' : 'Add to watchlist'}
                          >
                            {isStarred ? '★' : '☆'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {/* Investigation Pipeline Flow */}
          <div className="cyber-pipeline-box">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <div>
                <h2 style={{ fontSize: '16px', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                  Investigation Pipeline
                </h2>
                <p style={{ fontSize: '12.5px', color: '#94a3b8', margin: '4px 0 0 0' }}>
                  From raw APK intake to court-admissible forensic dossiers.
                </p>
              </div>

              <Link to="/cases/new" className="cyber-btn-primary" style={{ padding: '7px 14px', fontSize: '12px' }}>
                + New Investigation
              </Link>
            </div>

            <PipelineGraph />
          </div>
        </div>

        {/* Right Column: Live Active Analysis & Real-Time SSE Activity Stream */}
        <div>
          {/* Active Analysis Card (Real-Time Live Binding) */}
          <div className="cyber-panel-card">
            <div className="cyber-panel-header">
              <h2 className="cyber-panel-title">Active Investigation</h2>
              <span className="cyber-active-badge">
                <span className="dot" />
                REAL TIME
              </span>
            </div>

            {selected ? (
              <>
                <div className="cyber-active-sample-card">
                  <div className="cyber-phone-icon">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <rect width="14" height="20" x="5" y="2" rx="2" ry="2" />
                      <path d="M12 18h.01" />
                    </svg>
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: '13px', fontWeight: 700, color: '#ffffff' }}>
                      Case {selected.case_id.slice(0, 8)}
                    </div>
                    <div style={{ fontSize: '11px', color: '#94a3b8', fontFamily: 'var(--cyber-font-mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      Run: {selected.latest_run_id || selected.id.slice(0, 16)}
                    </div>
                  </div>
                </div>

                <div className="cyber-progress-meta">
                  <span>{activeProgress.label}</span>
                  <span style={{ color: '#00f0ff' }}>{activeProgress.step} ({activeProgress.percent}%)</span>
                </div>

                <div className="cyber-progress-track">
                  <div className="cyber-progress-bar" style={{ width: `${activeProgress.percent}%` }} />
                </div>

                <div className="cyber-checklist">
                  <div className="cyber-checklist-item completed">
                    <div className="cyber-checklist-left">
                      <svg className="cyber-check-circle" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#10b981" strokeWidth="2.5">
                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                        <polyline points="22 4 12 14.01 9 11.01" />
                      </svg>
                      <span>Intake & Cryptographic Validation</span>
                    </div>
                    <span style={{ color: '#10b981', fontSize: '11px' }}>Completed</span>
                  </div>

                  <div className={`cyber-checklist-item ${selected.status !== 'queued' && selected.status !== 'intake' ? 'completed' : 'in-progress'}`}>
                    <div className="cyber-checklist-left">
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={selected.status !== 'queued' && selected.status !== 'intake' ? '#10b981' : '#00f0ff'} strokeWidth="2.5">
                        {selected.status !== 'queued' && selected.status !== 'intake' ? (
                          <>
                            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                            <polyline points="22 4 12 14.01 9 11.01" />
                          </>
                        ) : (
                          <>
                            <circle cx="12" cy="12" r="8" />
                            <circle cx="12" cy="12" r="3" fill="#00f0ff" />
                          </>
                        )}
                      </svg>
                      <span>Static Analysis (JADX & Apktool)</span>
                    </div>
                    <span style={{ fontSize: '11px', color: selected.status !== 'queued' && selected.status !== 'intake' ? '#10b981' : '#00f0ff' }}>
                      {selected.status !== 'queued' && selected.status !== 'intake' ? 'Completed' : 'Running'}
                    </span>
                  </div>

                  <div className={`cyber-checklist-item ${selected.status === 'scored' || selected.status === 'reported' ? 'completed' : 'in-progress'}`}>
                    <div className="cyber-checklist-left">
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={selected.status === 'scored' || selected.status === 'reported' ? '#10b981' : '#00f0ff'} strokeWidth="2.5">
                        {selected.status === 'scored' || selected.status === 'reported' ? (
                          <>
                            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                            <polyline points="22 4 12 14.01 9 11.01" />
                          </>
                        ) : (
                          <>
                            <circle cx="12" cy="12" r="8" />
                            <circle cx="12" cy="12" r="3" fill="#00f0ff" />
                          </>
                        )}
                      </svg>
                      <span>MITRE ATT&CK & AI Reasoning</span>
                    </div>
                    <span style={{ fontSize: '11px', color: selected.status === 'scored' || selected.status === 'reported' ? '#10b981' : '#00f0ff' }}>
                      {selected.status === 'scored' || selected.status === 'reported' ? 'Completed' : 'Active'}
                    </span>
                  </div>
                </div>

                <Link
                  to={`/cases/${selected.id}`}
                  className="cyber-btn-glass"
                  style={{ width: '100%', justifyContent: 'center', marginTop: '16px', fontSize: '12px' }}
                >
                  Open Full Case Workspace →
                </Link>
              </>
            ) : (
              <div style={{ color: '#64748b', fontSize: '13px', textAlign: 'center', padding: '24px 0' }}>
                No active investigation selected.
              </div>
            )}
          </div>

          {/* Real-time SSE Live Event Stream */}
          <div className="cyber-panel-card">
            <div className="cyber-panel-header">
              <h2 className="cyber-panel-title">Live Pipeline Telemetry</h2>
              <span className="cyber-pill blue" style={{ fontSize: '10px' }}>
                SSE Stream
              </span>
            </div>

            <div className="cyber-activity-feed">
              {events.length === 0 ? (
                <div style={{ color: '#64748b', fontSize: '12px', padding: '16px 0', textAlign: 'center' }}>
                  Connected to event broker. Waiting for pipeline execution events...
                </div>
              ) : (
                events.slice(-5).reverse().map((ev, idx) => (
                  <div key={`${ev.event_id}-${idx}`} className="cyber-activity-item">
                    <div className="cyber-activity-icon network">
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
                      </svg>
                    </div>
                    <div className="cyber-activity-text">
                      <div className="cyber-activity-title">{ev.stage}</div>
                      <div className="cyber-activity-sub">{ev.status}</div>
                    </div>
                    <span className="cyber-activity-time">Live</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </AppLayout>
  );
}
