import React, { useState } from 'react';
import { useAuth } from '../../context/AuthContext';
import { useRouter, Link } from '../../routing/Router';
import { BellIcon, CasesIcon } from '../common/CyberIcons';

interface TopbarProps {
  onSearch?: (query: string) => void;
}

export function Topbar({ onSearch }: TopbarProps) {
  const { user, logout } = useAuth();
  const { navigate } = useRouter();
  const [searchValue, setSearchValue] = useState('');
  const [showUserMenu, setShowUserMenu] = useState(false);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      onSearch?.(searchValue);
      navigate(`/cases?q=${encodeURIComponent(searchValue)}`);
    }
  };

  const handleSignOut = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <header className="cyber-topbar">
      <div className="cyber-search-box">
        <CasesIcon size={16} color="#64748b" />
        <input
          type="text"
          placeholder="Search cases, evidence, indicators, or keywords..."
          value={searchValue}
          onChange={(e) => setSearchValue(e.target.value)}
          onKeyDown={handleKeyDown}
        />
        <span className="cyber-shortcut-key">Ctrl+K</span>
      </div>

      <div className="cyber-topbar-right">
        <nav className="cyber-nav-links-top">
          <Link to="/dashboard" className="cyber-top-link">
            Platform
          </Link>
          <Link to="/cases" className="cyber-top-link">
            Investigations
          </Link>
          <Link to="/threat-intel" className="cyber-top-link">
            Threat Intelligence
          </Link>
          <Link to="/evidence" className="cyber-top-link">
            Resources
          </Link>
        </nav>

        <button className="cyber-icon-btn" title="System alerts">
          <BellIcon size={18} />
          <span className="cyber-badge-dot" />
        </button>

        <div style={{ position: 'relative' }}>
          <div
            className="cyber-user-profile"
            onClick={() => setShowUserMenu(!showUserMenu)}
            title="User Account"
          >
            <div className="cyber-avatar-circle">{user.initials}</div>
            <div className="cyber-user-info">
              <span className="cyber-user-name">{user.name}</span>
              <span className="cyber-user-role">{user.role}</span>
            </div>
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="#64748b" strokeWidth="2.5">
              <polyline points="6 9 12 15 18 9" />
            </svg>
          </div>

          {showUserMenu && (
            <div
              style={{
                position: 'absolute',
                right: 0,
                top: '48px',
                width: '180px',
                background: '#091124',
                border: '1px solid rgba(0, 240, 255, 0.25)',
                borderRadius: '10px',
                padding: '6px',
                boxShadow: '0 10px 25px rgba(0, 0, 0, 0.5)',
                zIndex: 100,
              }}
            >
              <button
                onClick={() => {
                  setShowUserMenu(false);
                  navigate('/settings');
                }}
                style={{
                  width: '100%',
                  textAlign: 'left',
                  padding: '8px 12px',
                  background: 'transparent',
                  border: 'none',
                  color: '#cbd5e1',
                  fontSize: '12px',
                  cursor: 'pointer',
                  borderRadius: '6px',
                }}
                onMouseEnter={(e) => (e.currentTarget.style.background = 'rgba(0, 240, 255, 0.08)')}
                onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
              >
                Settings & Preferences
              </button>
              <div style={{ height: '1px', background: 'rgba(255, 255, 255, 0.08)', margin: '4px 0' }} />
              <button
                onClick={handleSignOut}
                style={{
                  width: '100%',
                  textAlign: 'left',
                  padding: '8px 12px',
                  background: 'transparent',
                  border: 'none',
                  color: '#f87171',
                  fontSize: '12px',
                  cursor: 'pointer',
                  borderRadius: '6px',
                }}
                onMouseEnter={(e) => (e.currentTarget.style.background = 'rgba(239, 68, 68, 0.12)')}
                onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
              >
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}

