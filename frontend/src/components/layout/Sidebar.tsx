import React from 'react';
import { Link, useRouter } from '../../routing/Router';
import garudLogo from '../../assets/logo.png';
import {
  DashboardIcon,
  PlusIcon,
  CasesIcon,
  EvidenceIcon,
  PipelineIcon,
  ReportsIcon,
  ThreatIntelIcon,
  DigitalTwinIcon,
  SettingsIcon,
  ShieldCheckIcon,
} from '../common/CyberIcons';

export function Sidebar() {
  const { currentPath } = useRouter();

  const navItems = [
    { name: 'Dashboard', path: '/dashboard', icon: DashboardIcon },
    { name: 'New Case', path: '/cases/new', icon: PlusIcon },
    { name: 'Investigations', path: '/cases', icon: CasesIcon },
    { name: 'Evidence', path: '/evidence', icon: EvidenceIcon },
    { name: 'Pipeline', path: '/pipeline', icon: PipelineIcon },
    { name: 'Reports', path: '/reports', icon: ReportsIcon },
    { name: 'Threat Intel', path: '/threat-intel', icon: ThreatIntelIcon },
    { name: 'Digital Twin', path: '/digital-twin', icon: DigitalTwinIcon },
    { name: 'Settings', path: '/settings', icon: SettingsIcon },
  ];

  return (
    <aside className="cyber-sidebar">
      <div>
        <Link to="/dashboard" className="cyber-sidebar-logo" title="GARUD-AI Platform">
          <img src={garudLogo} alt="GARUD-AI" />
        </Link>
        <nav className="cyber-nav-list">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive =
              currentPath === item.path ||
              (item.path === '/cases' && currentPath.startsWith('/cases/') && currentPath !== '/cases/new');

            return (
              <Link
                key={item.path}
                to={item.path}
                className={`cyber-nav-item ${isActive ? 'active' : ''}`}
              >
                <Icon className="cyber-nav-icon" />
                <span>{item.name}</span>
              </Link>
            );
          })}
        </nav>
      </div>

      <div className="cyber-sidebar-footer">
        <div className="cyber-secure-pill">
          <ShieldCheckIcon className="cyber-secure-icon" />
          <div className="cyber-secure-text">
            <span className="cyber-secure-title">
              Enterprise Secure <span className="dot" />
            </span>
            <span className="cyber-secure-sub">SOC 2 Ready • v1.0.0</span>
          </div>
        </div>
      </div>
    </aside>
  );
}

