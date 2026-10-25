import React, { ReactNode, useState, useEffect } from 'react';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';
import { useAuth } from '../../context/AuthContext';
import { useCase } from '../../context/CaseContext';
import { useRouter } from '../../routing/Router';
import { CommandPalette } from '../../CommandPalette';
import { ReportExportModal } from '../../ReportExportModal';

interface AppLayoutProps {
  children: ReactNode;
}

export function AppLayout({ children }: AppLayoutProps) {
  const { tokens } = useAuth();
  const { selected, selectInvestigationById } = useCase();
  const { navigate } = useRouter();

  const [isCommandPaletteOpen, setIsCommandPaletteOpen] = useState(false);
  const [isExportModalOpen, setIsExportModalOpen] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setIsCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleSelectInvestigation = async (id: string) => {
    setIsCommandPaletteOpen(false);
    await selectInvestigationById(id);
    navigate(`/cases/${id}`);
  };

  const handleSelectTab = (tab: string) => {
    setIsCommandPaletteOpen(false);
    if (selected) {
      navigate(`/cases/${selected.id}#${tab}`);
    } else {
      navigate('/cases');
    }
  };

  const handleOpenUpload = () => {
    setIsCommandPaletteOpen(false);
    navigate('/cases/new');
  };

  const handleOpenReportModal = () => {
    setIsCommandPaletteOpen(false);
    setIsExportModalOpen(true);
  };

  return (
    <div className="cyber-app-shell">
      <div className="cyber-grid-overlay" />
      <div className="cyber-radial-glow" />
      <Sidebar />
      <div className="cyber-main-wrap">
        <Topbar onSearch={() => setIsCommandPaletteOpen(true)} />
        <main className="cyber-content-area">{children}</main>
      </div>

      {/* Global Command Palette (Ctrl+K or Cmd+K) */}
      <CommandPalette
        isOpen={isCommandPaletteOpen}
        onClose={() => setIsCommandPaletteOpen(false)}
        token={tokens?.access_token || ''}
        onSelectInvestigation={handleSelectInvestigation}
        onSelectTab={handleSelectTab}
        onOpenUpload={handleOpenUpload}
        onOpenReportModal={handleOpenReportModal}
      />

      {/* Global Report Export Modal */}
      {isExportModalOpen && selected && (
        <ReportExportModal
          isOpen={isExportModalOpen}
          onClose={() => setIsExportModalOpen(false)}
          investigationId={selected.id}
          token={tokens?.access_token || ''}
          packageName={`Specimen-${selected.id.slice(0, 8)}`}
          riskScore={75}
        />
      )}
    </div>
  );
}
