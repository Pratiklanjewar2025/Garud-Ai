import React, { useState } from 'react';
import { AppLayout } from '../components/layout/AppLayout';
import { CasesIcon, ShieldCheckIcon } from '../components/common/CyberIcons';

export function EvidencePage() {
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  const evidenceList = [
    {
      id: 'ev-01',
      name: 'AndroidManifest.xml',
      caseId: 'GARUD-2024-001245',
      type: 'Manifest',
      size: '48 KB',
      sha256: '8b91a27e9012c483a91283746591029384756192837465910293847561928374',
      tool: 'Apktool v2.9.3',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-02',
      name: 'classes.dex',
      caseId: 'GARUD-2024-001245',
      type: 'DEX Bytecode',
      size: '2.8 MB',
      sha256: '9a82b37c01928374659102938475619283746591029384756192837465910293',
      tool: 'JADX-core v1.5.0',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-03',
      name: 'classes2.dex (encrypted)',
      caseId: 'GARUD-2024-001245',
      type: 'Encrypted DEX',
      size: '1.1 MB',
      sha256: '1029384756192837465910293847561928374659102938475619283746591029',
      tool: 'Custom Bytecode Extractor',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-04',
      name: 'runtime_traffic.pcap',
      caseId: 'GARUD-2024-001245',
      type: 'Network PCAP',
      size: '3.4 MB',
      sha256: '4756192837465910293847561928374659102938475619283746591029384756',
      tool: 'tcpdump / Sinkhole Gateway',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-05',
      name: 'state_overlay_login.png',
      caseId: 'GARUD-2024-001245',
      type: 'Screenshot',
      size: '312 KB',
      sha256: '5619283746591029384756192837465910293847561928374659102938475619',
      tool: 'Digital Twin Frame Grabber',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-06',
      name: 'res/layout/activity_login.xml',
      caseId: 'GARUD-2024-001245',
      type: 'Resource Layout',
      size: '12 KB',
      sha256: '6192837465910293847561928374659102938475619283746591029384756192',
      tool: 'AXML Parser',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-07',
      name: 'frida_hook_keystore.log',
      caseId: 'GI-2025-0042',
      type: 'Runtime Logs',
      size: '89 KB',
      sha256: '7192837465910293847561928374659102938475619283746591029384756192',
      tool: 'Dynamic Frida Interceptor',
      custody: 'Merkle Verified',
    },
    {
      id: 'ev-08',
      name: 'libnative-payload.so',
      caseId: 'GI-2025-0039',
      type: 'Native Binary',
      size: '1.4 MB',
      sha256: '8192837465910293847561928374659102938475619283746591029384756192',
      tool: 'ELF Parser v2',
      custody: 'Merkle Verified',
    },
  ];

  const filtered = evidenceList.filter((e) => {
    const matchesSearch =
      e.name.toLowerCase().includes(search.toLowerCase()) ||
      e.caseId.toLowerCase().includes(search.toLowerCase()) ||
      e.type.toLowerCase().includes(search.toLowerCase());
    const matchesFilter = filter === 'all' || e.type.toLowerCase().includes(filter.toLowerCase());
    return matchesSearch && matchesFilter;
  });

  const handleDownload = (name: string) => {
    const blob = new Blob([`GARUD-AI Scoped Forensic Evidence: ${name}\nChain of custody verified with SHA-256 Merkle root.`], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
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

      {/* Search and Filters */}
      <div className="cyber-panel-card" style={{ padding: '16px 20px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '16px', marginBottom: '20px' }}>
        <div className="cyber-search-box" style={{ maxWidth: '400px', padding: '6px 14px' }}>
          <CasesIcon size={15} color="#64748b" />
          <input
            type="text"
            placeholder="Search artifacts by name, SHA256 or case..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <div style={{ display: 'flex', gap: '6px' }}>
          {[
            { id: 'all', label: 'All Artifacts' },
            { id: 'manifest', label: 'Manifest' },
            { id: 'dex', label: 'DEX Files' },
            { id: 'network', label: 'Network PCAPs' },
            { id: 'log', label: 'Logs & Traces' },
            { id: 'native', label: 'Native Binaries' },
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
        <table className="cyber-table">
          <thead>
            <tr>
              <th>Artifact Name</th>
              <th>Case ID</th>
              <th>Type</th>
              <th>Size</th>
              <th>SHA-256 Checksum</th>
              <th>Source Tool</th>
              <th>Chain Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((item) => (
              <tr key={item.id} className="cyber-table-row">
                <td>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600, color: '#f8fafc' }}>
                    <span style={{ color: '#00f0ff' }}>📄</span>
                    <span style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '13px' }}>{item.name}</span>
                  </div>
                </td>
                <td style={{ color: '#38bdf8', fontFamily: 'var(--cyber-font-mono)' }}>{item.caseId}</td>
                <td>
                  <span className="cyber-pill blue">{item.type}</span>
                </td>
                <td style={{ color: '#cbd5e1', fontSize: '12px' }}>{item.size}</td>
                <td style={{ fontFamily: 'var(--cyber-font-mono)', fontSize: '11px', color: '#64748b' }}>
                  {item.sha256.slice(0, 16)}...
                </td>
                <td style={{ fontSize: '12px', color: '#94a3b8' }}>{item.tool}</td>
                <td>
                  <span className="cyber-pill green" style={{ fontSize: '10px' }}>
                    ✓ {item.custody}
                  </span>
                </td>
                <td>
                  <button
                    type="button"
                    onClick={() => handleDownload(item.name)}
                    className="cyber-btn-glass"
                    style={{ padding: '4px 10px', fontSize: '11px' }}
                  >
                    ⬇ Download
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </AppLayout>
  );
}

