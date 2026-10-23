import React, { useState, useEffect, useRef } from 'react';
import { InvestigationListItem, apiGet } from './contracts';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  token: string;
  onSelectInvestigation: (id: string) => void;
  onSelectTab: (tab: string) => void;
  onOpenUpload: () => void;
  onOpenReportModal: () => void;
}

interface ActionItem {
  id: string;
  title: string;
  category: 'action' | 'tab' | 'investigation';
  shortcut?: string;
  badge?: string;
  icon: string;
  action: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  token,
  onSelectInvestigation,
  onSelectTab,
  onOpenUpload,
  onOpenReportModal,
}) => {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [investigations, setInvestigations] = useState<InvestigationListItem[]>([]);
  const [loading, setLoading] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
      loadRecentInvestigations();
    }
  }, [isOpen]);

  const loadRecentInvestigations = async (searchTerm = '') => {
    try {
      setLoading(true);
      const url = searchTerm
        ? `/api/v1/investigations?limit=8&search=${encodeURIComponent(searchTerm)}`
        : `/api/v1/investigations?limit=8`;
      const data = await apiGet<InvestigationListItem[]>(url, token);
      setInvestigations(data || []);
    } catch {
      // Ignore background errors in palette
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = setTimeout(() => {
      if (isOpen && query.trim()) {
        loadRecentInvestigations(query.trim());
      }
    }, 200);
    return () => clearTimeout(timer);
  }, [query]);

  // Static commands list
  const staticCommands: ActionItem[] = [
    {
      id: 'cmd-upload',
      title: 'Upload Specimen APK for Triage',
      category: 'action',
      shortcut: 'U',
      icon: '📤',
      action: () => {
        onOpenUpload();
        onClose();
      },
    },
    {
      id: 'cmd-export-report',
      title: 'Generate & Export Forensic Report (PDF / JSON)',
      category: 'action',
      shortcut: 'P',
      badge: 'USP 8',
      icon: '📑',
      action: () => {
        onOpenReportModal();
        onClose();
      },
    },
    {
      id: 'cmd-compare',
      title: 'Side-by-Side Multi-APK Comparison',
      category: 'tab',
      badge: 'USP 7',
      icon: '⚖️',
      action: () => {
        onSelectTab('compare');
        onClose();
      },
    },
    {
      id: 'cmd-feeds',
      title: 'Live Global Threat Feeds & Memory Bank',
      category: 'tab',
      badge: 'USP 1',
      icon: '🌐',
      action: () => {
        onSelectTab('threat_feeds');
        onClose();
      },
    },
    {
      id: 'cmd-custody',
      title: 'Cryptographic Chain of Custody & Coverage Matrix',
      category: 'tab',
      badge: 'USP 2',
      icon: '⛓️',
      action: () => {
        onSelectTab('forensic_chain');
        onClose();
      },
    },
    {
      id: 'cmd-risk',
      title: 'Explainable Risk Scoring & Campaign Correlation',
      category: 'tab',
      badge: 'USP 5',
      icon: '🛡️',
      action: () => {
        onSelectTab('risk_campaign');
        onClose();
      },
    },
    {
      id: 'cmd-ai',
      title: 'Multi-Agent Cybersecurity RAG & Attribution',
      category: 'tab',
      badge: 'USP 4',
      icon: '🤖',
      action: () => {
        onSelectTab('rag_ai');
        onClose();
      },
    },
    {
      id: 'cmd-dna',
      title: '64-Dimensional Malware DNA & Variant Radar',
      category: 'tab',
      icon: '🧬',
      action: () => {
        onSelectTab('dna');
        onClose();
      },
    },
    {
      id: 'cmd-twin',
      title: 'Digital Twin UI Exploration & Controlled Replay',
      category: 'tab',
      badge: 'USP 3',
      icon: '📱',
      action: () => {
        onSelectTab('twin');
        onClose();
      },
    },
  ];

  // Dynamic investigation commands
  const invCommands: ActionItem[] = investigations.map((inv) => ({
    id: `inv-${inv.id}`,
    title: `${inv.package_name || inv.label || 'Android Specimen'} (${inv.version_name || 'v1.0'})`,
    category: 'investigation',
    badge: inv.status.toUpperCase(),
    icon: '📦',
    action: () => {
      onSelectInvestigation(inv.id);
      onClose();
    },
  }));

  const allFiltered: ActionItem[] = [
    ...staticCommands.filter((c) =>
      c.title.toLowerCase().includes(query.toLowerCase()) ||
      (c.badge && c.badge.toLowerCase().includes(query.toLowerCase()))
    ),
    ...invCommands,
  ];

  // Keyboard navigation
  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev + 1) % (allFiltered.length || 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev - 1 + allFiltered.length) % (allFiltered.length || 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (allFiltered[selectedIndex]) {
        allFiltered[selectedIndex].action();
      }
    }
  };

  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="GARUD-AI Command Palette"
      style={{
        position: 'fixed',
        inset: 0,
        backgroundColor: 'rgba(5, 8, 17, 0.75)',
        backdropFilter: 'blur(8px)',
        zIndex: 9999,
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'center',
        paddingTop: '10vh',
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        style={{
          width: '100%',
          maxWidth: '640px',
          backgroundColor: '#0a0f1d',
          border: '1px solid #1e293b',
          borderRadius: '12px',
          boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.7), 0 0 20px rgba(0, 240, 255, 0.15)',
          overflow: 'hidden',
          display: 'flex',
          flexDirection: 'column',
        }}
      >
        {/* Search Input Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            padding: '14px 18px',
            borderBottom: '1px solid #1e293b',
            gap: '12px',
          }}
        >
          <span style={{ fontSize: '1.2rem', color: '#00f0ff' }}>🔍</span>
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            onKeyDown={handleKeyDown}
            placeholder="Search investigations, forensic tools, or type a command... (Esc to close)"
            style={{
              flex: 1,
              backgroundColor: 'transparent',
              border: 'none',
              color: '#f8fafc',
              fontSize: '1rem',
              outline: 'none',
              fontFamily: 'inherit',
            }}
          />
          <kbd
            style={{
              padding: '2px 6px',
              backgroundColor: '#162038',
              border: '1px solid #334155',
              borderRadius: '4px',
              fontSize: '0.75rem',
              color: '#94a3b8',
            }}
          >
            ESC
          </kbd>
        </div>

        {/* Results List */}
        <div
          style={{
            maxHeight: '380px',
            overflowY: 'auto',
            padding: '8px',
          }}
        >
          {loading && (
            <div style={{ padding: '12px', color: '#64748b', textAlign: 'center', fontSize: '0.85rem' }}>
              Searching live investigations...
            </div>
          )}

          {allFiltered.length === 0 && !loading && (
            <div style={{ padding: '24px', textAlign: 'center', color: '#64748b' }}>
              No commands or investigations match "{query}".
            </div>
          )}

          {allFiltered.map((item, idx) => {
            const isSelected = idx === selectedIndex;
            return (
              <div
                key={item.id}
                role="button"
                tabIndex={0}
                onClick={item.action}
                onMouseEnter={() => setSelectedIndex(idx)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '10px 14px',
                  borderRadius: '6px',
                  cursor: 'pointer',
                  backgroundColor: isSelected ? 'rgba(0, 240, 255, 0.12)' : 'transparent',
                  border: isSelected ? '1px solid rgba(0, 240, 255, 0.3)' : '1px solid transparent',
                  transition: 'background-color 100ms ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <span style={{ fontSize: '1.1rem' }}>{item.icon}</span>
                  <span
                    style={{
                      color: isSelected ? '#00f0ff' : '#f8fafc',
                      fontWeight: isSelected ? 600 : 400,
                      fontSize: '0.9rem',
                    }}
                  >
                    {item.title}
                  </span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  {item.badge && (
                    <span
                      style={{
                        padding: '2px 8px',
                        backgroundColor: '#162038',
                        border: '1px solid #334155',
                        borderRadius: '9999px',
                        fontSize: '0.7rem',
                        fontWeight: 600,
                        color: '#00f0ff',
                        letterSpacing: '0.05em',
                      }}
                    >
                      {item.badge}
                    </span>
                  )}
                  {item.shortcut && (
                    <kbd
                      style={{
                        padding: '2px 6px',
                        backgroundColor: '#1e293b',
                        borderRadius: '4px',
                        fontSize: '0.7rem',
                        color: '#94a3b8',
                      }}
                    >
                      {item.shortcut}
                    </kbd>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {/* Footer shortcuts helper */}
        <div
          style={{
            padding: '8px 16px',
            backgroundColor: '#070a14',
            borderTop: '1px solid #1e293b',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '0.75rem',
            color: '#64748b',
          }}
        >
          <div style={{ display: 'flex', gap: '12px' }}>
            <span>↑↓ Navigate</span>
            <span>↵ Select</span>
            <span>Esc Close</span>
          </div>
          <span style={{ color: '#00f0ff' }}>GARUD-AI Intelligence Core</span>
        </div>
      </div>
    </div>
  );
};

