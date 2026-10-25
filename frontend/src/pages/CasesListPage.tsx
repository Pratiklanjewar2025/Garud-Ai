import React, { useState } from 'react';
import { useCase } from '../context/CaseContext';
import { useAuth } from '../context/AuthContext';
import { useWatchlist } from '../context/WatchlistContext';
import { useRouter, Link } from '../routing/Router';
import { AppLayout } from '../components/layout/AppLayout';
import { AndroidIcon, CasesIcon, PlusIcon } from '../components/common/CyberIcons';

export function CasesListPage() {
  const { items, setSelected } = useCase();
  const { user } = useAuth();
  const { navigate } = useRouter();
  const { isWatchlisted, toggleWatchlist, watchlistCount } = useWatchlist();
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const filtered = items.filter((c) => {
    const matchesSearch =
      c.id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.case_id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.status.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesStatus =
      statusFilter === 'all' ||
      (statusFilter === 'active' && c.status !== 'reported' && c.status !== 'scored') ||
      (statusFilter === 'completed' && (c.status === 'reported' || c.status === 'scored')) ||
      (statusFilter === 'partial' && c.coverage_status === 'partial') ||
      (statusFilter === 'watchlist' && isWatchlisted(c.id));

    return matchesSearch && matchesStatus;
  });

  const handleRowClick = (item: any) => {
    setSelected(item);
    navigate(`/cases/${item.id}`);
  };

  return (
    <AppLayout>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
        <div>
          <h1 style={{ fontSize: '26px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
            Investigations Directory
          </h1>
          <p style={{ fontSize: '13px', color: '#94a3b8', margin: '4px 0 0 0' }}>
            Comprehensive repository of APK specimens, forensic analyses, and threat intelligence.
          </p>
        </div>

        <Link to="/cases/new" className="cyber-btn-primary">
          <PlusIcon size={16} />
          New Investigation
        </Link>
      </div>

      {/* Filter and Search Bar */}
      <div
        className="cyber-panel-card"
        style={{
          padding: '16px 20px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '16px',
          marginBottom: '20px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: 1, maxWidth: '420px' }}>
          <div className="cyber-search-box" style={{ width: '100%', padding: '6px 14px' }}>
            <CasesIcon size={15} color="#64748b" />
            <input
              type="text"
              placeholder="Filter by UUID or case ID..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>
        </div>

        <div style={{ display: 'flex', gap: '6px' }}>
          {[
            { id: 'all', label: `All Cases (${items.length})` },
            { id: 'watchlist', label: `★ Watchlist (${watchlistCount})` },
            { id: 'active', label: 'Active Pipeline' },
            { id: 'partial', label: 'Partial Coverage' },
            { id: 'completed', label: 'Scored / Reported' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setStatusFilter(tab.id)}
              style={{
                background: statusFilter === tab.id ? 'rgba(0, 240, 255, 0.15)' : 'rgba(255, 255, 255, 0.04)',
                border: `1px solid ${statusFilter === tab.id ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                color: statusFilter === tab.id ? '#00f0ff' : '#94a3b8',
                padding: '6px 14px',
                borderRadius: '8px',
                fontSize: '12px',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table Card */}
      <div className="cyber-panel-card" style={{ padding: '8px' }}>
        <table className="cyber-table">
          <thead>
            <tr>
              <th>Case ID</th>
              <th>Investigation UUID</th>
              <th>Coverage</th>
              <th>Status</th>
              <th>Analyst</th>
              <th>Created Date</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', padding: '36px', color: '#64748b' }}>
                  No investigations recorded in PostgreSQL matching your query.
                </td>
              </tr>
            ) : (
              filtered.map((item) => {
                const isCritical = item.status === 'failed' || item.coverage_status === 'partial';
                const isDone = item.status === 'reported' || item.status === 'scored';
                const pillColor = isDone ? 'green' : isCritical ? 'red' : 'blue';

                return (
                  <tr
                    key={item.id}
                    className="cyber-table-row"
                    onClick={() => handleRowClick(item)}
                  >
                    <td>
                      <div className="cyber-sample-cell">
                        <AndroidIcon className="cyber-android-icon" />
                        <span style={{ fontFamily: 'var(--cyber-font-mono)', fontWeight: 700, color: '#f8fafc' }}>
                          Case {item.case_id.slice(0, 8)}
                        </span>
                      </div>
                    </td>
                    <td style={{ fontFamily: 'var(--cyber-font-mono)', color: '#38bdf8', fontSize: '12px' }}>
                      {item.id}
                    </td>
                    <td style={{ textTransform: 'capitalize', color: '#cbd5e1', fontSize: '12.5px' }}>
                      {item.coverage_status.replaceAll('_', ' ')}
                    </td>
                    <td>
                      <span className={`cyber-pill ${pillColor}`}>{item.status.toUpperCase()}</span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span
                          style={{
                            width: '22px',
                            height: '22px',
                            borderRadius: '50%',
                            background: '#0284c7',
                            color: '#fff',
                            fontSize: '10px',
                            fontWeight: 700,
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                          }}
                        >
                          {user.initials}
                        </span>
                        <span style={{ fontSize: '12px' }}>{user.name}</span>
                      </div>
                    </td>
                    <td style={{ fontSize: '12px', color: '#94a3b8' }}>
                      {item.created_at ? new Date(item.created_at).toLocaleString() : 'Recent'}
                    </td>
                    <td>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleRowClick(item);
                        }}
                        className="cyber-btn-glass"
                        style={{ padding: '4px 10px', fontSize: '11px' }}
                      >
                        Inspect →
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </AppLayout>
  );
}
