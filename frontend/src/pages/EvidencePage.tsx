import React, { useState } from 'react';
import { Link } from '../routing/Router';
import { AppLayout } from '../components/layout/AppLayout';
import { CasesIcon, ShieldCheckIcon } from '../components/common/CyberIcons';
import { useCase } from '../context/CaseContext';
import type { EvidencePublic } from '../contracts';

export function EvidencePage() {
  const { items, selected, selectInvestigationById, evidence, downloadEvidence, busy } = useCase();
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const handleDownload = async (item: EvidencePublic) => {
    setDownloadingId(item.id);
    try {
      await downloadEvidence(item);
    } finally {
      setDownloadingId(null);
    }
  };

  const filtered = evidence.filter((e) => {
    const matchesSearch =
      e.kind.toLowerCase().includes(search.toLowerCase()) ||
      e.sha256.toLowerCase().includes(search.toLowerCase()) ||
      e.source_tool.toLowerCase().includes(search.toLowerCase());
    const matchesFilter =
      filter === 'all' ||
      (filter === 'manifest' && e.kind.includes('manifest')) ||
      (filter === 'profile' && (e.kind.includes('profile') || e.kind.includes('inventory'))) ||
      (filter === 'intel' && (e.kind.includes('matrix') || e.kind.includes('ioc'))) ||
      (filter === 'report' && e.kind.includes('report'));
    return matchesSearch && matchesFilter;
  });

  const formatSize = (bytes: number) => {
    if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(2)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${bytes} B`;
  };

  return (
    <AppLayout>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
        <div>
          <h1 style={{ fontSize: '28px', fontWeight: 800, color: '#ffffff', margin: 0 }}>
            Forensic Evidence Repository
          </h1>
          <p style={{ fontSize: '14px', color: '#94a3b8', margin: '6px 0 0 0' }}>
            Cryptographically sealed artifacts, decompiled sources, network PCAPs, and execution logs.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          {items.length > 0 && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{ fontSize: '12px', color: '#94a3b8' }}>Active Investigation:</span>
              <select
                value={selected?.id || ''}
                onChange={(e) => void selectInvestigationById(e.target.value)}
                style={{
                  background: 'rgba(15, 23, 42, 0.8)',
                  border: '1px solid rgba(0, 240, 255, 0.4)',
                  color: '#00f0ff',
                  borderRadius: '6px',
                  padding: '6px 10px',
                  fontSize: '12px',
                  fontFamily: 'var(--cyber-font-mono)',
                }}
              >
                {items.map((it) => (
                  <option key={it.id} value={it.id}>
                    Case #{it.case_id.slice(0, 8)} ({it.status})
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="cyber-secure-pill" style={{ padding: '8px 14px' }}>
            <ShieldCheckIcon size={18} color="#10b981" />
            <div className="cyber-secure-text">
              <span className="cyber-secure-title" style={{ fontSize: '11px' }}>
                Chain of Custody Active <span className="dot" />
              </span>
              <span className="cyber-secure-sub" style={{ fontSize: '9px' }}>SHA-256 Merkle Tree</span>
            </div>
          </div>
        </div>
      </div>

      {/* Search and Filters */}
      <div className="cyber-panel-card" style={{ padding: '16px 20px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '16px', marginBottom: '20px' }}>
        <div className="cyber-search-box" style={{ maxWidth: '400px', padding: '6px 14px' }}>
          <CasesIcon size={15} color="#64748b" />
          <input
            type="text"
            placeholder="Search artifacts by kind, SHA256 or tool..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <div style={{ display: 'flex', gap: '6px' }}>
          {[
            { id: 'all', label: 'All Artifacts' },
            { id: 'manifest', label: 'Manifests' },
            { id: 'profile', label: 'Profiles & Inventory' },
            { id: 'intel', label: 'Threat Intel / IOCs' },
            { id: 'report', label: 'Reports' },
          ].map((btn) => (
            <button
              key={btn.id}
              onClick={() => setFilter(btn.id)}
              style={{
                background: filter === btn.id ? 'rgba(0, 240, 255, 0.15)' : 'rgba(255, 255, 255, 0.04)',
                border: `1px solid ${filter === btn.id ? '#00f0ff' : 'rgba(255, 255, 255, 0.08)'}`,
                color: filter === btn.id ? '#00f0ff' : '#94a3b8',
                padding: '6px 12px',
                borderRadius: '8px',
                fontSize: '12px',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {btn.label}
            </button>
          ))}
        </div>
      </div>

      {/* Evidence Table */}
      <div className="cyber-panel-card" style={{ padding: '8px' }}>
        {evidence.length === 0 ? (
          <div style={{ padding: '48px', textAlign: 'center', color: '#94a3b8' }}>
            <div style={{ fontSize: '36px', marginBottom: '12px' }}>🔒</div>
            <h3 style={{ fontSize: '18px', fontWeight: 700, color: '#ffffff', margin: '0 0 8px 0' }}>
              No Sealed Evidence Artifacts Found
            </h3>
            <p style={{ fontSize: '13px', color: '#64748b', maxWidth: '480px', margin: '0 auto 20px auto' }}>
              {selected
                ? `Investigation #${selected.case_id.slice(0, 8)} does not have sealed artifacts yet. Run intake or static analysis to extract cryptographic evidence.`
                : 'Upload an APK specimen or select an active investigation to inspect forensic artifacts.'}
            </p>
            <Link to="/cases/new" className="cyber-btn-primary" style={{ textDecoration: 'none', fontSize: '12px' }}>
              + Upload Specimen APK
            </Link>
          </div>
        ) : (
          <table className="cyber-table">
            <thead>
              <tr>
                <th>Artifact Kind</th>
                <th>MIME Type</th>
                <th>Observation</th>
                <th>Byte Size</th>
                <th>SHA-256 Checksum</th>
                <th>Source Tool</th>
                <th>Validation</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => (
                <tr key={item.id} className="cyber-table-row">
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600, color: '#f8fafc' }}>
                      <span style={{ color: '#00f0ff' }}>📦</span>
                      <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '13px' }}>{item.kind}</span>
                    </div>
                  </td>
                  <td style={{ color: '#38bdf8', fontFamily: 'var(--cyber-font-mono)', fontSize: '12px' }}>
                    {item.mime}
                  </td>
                  <td>
                    <span className="cyber-pill blue">{item.observation_kind}</span>
                  </td>
                  <td style={{ color: '#cbd5e1', fontSize: '12px' }}>
                    {formatSize(item.byte_length)}
                  </td>
                  <td style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '11px', color: '#64748b' }}>
                    {item.sha256 ? `${item.sha256.slice(0, 16)}...` : 'n/a'}
                  </td>
                  <td style={{ fontSize: '12px', color: '#94a3b8' }}>
                    {item.source_tool} v{item.tool_version}
                  </td>
                  <td>
                    <span className={`cyber-pill ${item.validation_result === 'verified' ? 'green' : 'amber'}`} style={{ fontSize: '10px' }}>
                      ✓ {item.validation_result}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      disabled={downloadingId === item.id || busy}
                      onClick={() => void handleDownload(item)}
                      className="cyber-btn-glass"
                      style={{ padding: '4px 10px', fontSize: '11px' }}
                    >
                      {downloadingId === item.id ? '⏳ Fetching...' : '⬇ Download'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </AppLayout>
  );
}
