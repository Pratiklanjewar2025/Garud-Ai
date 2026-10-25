import React from 'react';
import { useRouter } from './routing/Router';
import { useAuth } from './context/AuthContext';
import { LandingPage } from './landing/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { CasesListPage } from './pages/CasesListPage';
import { NewCasePage } from './pages/NewCasePage';
import { CaseDetailPage } from './pages/CaseDetailPage';
import { PipelinePage } from './pages/PipelinePage';
import { EvidencePage } from './pages/EvidencePage';
import { ReportsPage } from './pages/ReportsPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { DigitalTwinPage } from './pages/DigitalTwinPage';
import { SettingsPage } from './pages/SettingsPage';

export function AppRoutes() {
  const { currentPath, navigate } = useRouter();
  const { isAuthenticated } = useAuth();

  // Navigation callback from Landing page
  const handleNavigateFromLanding = () => {
    if (isAuthenticated) {
      navigate('/dashboard');
    } else {
      navigate('/login');
    }
  };

  // Route matching
  if (currentPath === '/' || currentPath === '') {
    return <LandingPage onNavigateToApp={handleNavigateFromLanding} />;
  }

  if (currentPath === '/login') {
    return <LoginPage />;
  }

  if (currentPath === '/dashboard' || currentPath === '/app') {
    return <DashboardPage />;
  }

  if (currentPath === '/cases' || currentPath === '/investigations') {
    return <CasesListPage />;
  }

  if (currentPath === '/cases/new') {
    return <NewCasePage />;
  }

  if (currentPath.startsWith('/cases/')) {
    return <CaseDetailPage />;
  }

  if (currentPath === '/pipeline') {
    return <PipelinePage />;
  }

  if (currentPath === '/evidence') {
    return <EvidencePage />;
  }

  if (currentPath === '/reports') {
    return <ReportsPage />;
  }

  if (currentPath === '/threat-intel') {
    return <ThreatIntelPage />;
  }

  if (currentPath === '/digital-twin') {
    return <DigitalTwinPage />;
  }

  if (currentPath === '/settings') {
    return <SettingsPage />;
  }

  // Fallback route: default to Dashboard if logged in or Landing if not
  return <DashboardPage />;
}

