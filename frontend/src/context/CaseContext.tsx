import React, { createContext, useContext, useState, useEffect, useCallback, ReactNode, useRef } from 'react';
import { useAuth } from './AuthContext';
import type {
  AIInsightsView,
  ApkMetadata,
  CertificateView,
  CodeHit,
  CodeView,
  ComponentItem,
  DNAProfileView,
  EvidencePublic,
  Finding,
  Investigation,
  InvestigationReportView,
  IOCView,
  LibraryView,
  MITREAttackView,
  PermissionItem,
  ResourceView,
  RuntimeView,
  SimilarSampleView,
  StaticView,
  UIGraphView,
  UIReplayView,
} from '../contracts';

export interface ProgressEventItem {
  event_id: number;
  stage: string;
  status: string;
}

export interface CaseMetrics {
  totalInvestigations: number;
  malwareIdentified: number;
  activeCases: number;
  reportsGenerated: number;
}

interface CaseContextType {
  items: Investigation[];
  metrics: CaseMetrics;
  selected: Investigation | null;
  setSelected: (item: Investigation | null) => void;
  selectInvestigationById: (id: string) => Promise<Investigation | null>;
  evidence: EvidencePublic[];
  findings: Finding[];
  metadata: StaticView<ApkMetadata> | null;
  permissions: StaticView<PermissionItem[]> | null;
  components: StaticView<ComponentItem[]> | null;
  certificates: CertificateView | null;
  resources: ResourceView | null;
  code: CodeView | null;
  evasion: StaticView<CodeHit[]> | null;
  libraries: LibraryView | null;
  runtime: RuntimeView | null;
  graph: UIGraphView | null;
  replay: UIReplayView | null;
  iocs: IOCView[];
  mitre: MITREAttackView | null;
  insights: AIInsightsView | null;
  reports: InvestigationReportView[];
  dna: DNAProfileView | null;
  similar: SimilarSampleView | null;
  events: ProgressEventItem[];
  busy: boolean;
  error: string | null;
  message: string | null;
  setError: (err: string | null) => void;
  setMessage: (msg: string | null) => void;
  refreshList: () => Promise<void>;
  refreshSelected: () => Promise<void>;
  uploadApk: (file: File, title: string) => Promise<string>;
  queueStatic: () => Promise<void>;
  queueCode: () => Promise<void>;
  queueRuntime: () => Promise<void>;
  queueExploration: () => Promise<void>;
  triggerEnrichment: () => Promise<void>;
  generateReport: (type: 'executive' | 'technical', fmt: 'html' | 'markdown' | 'json' | 'pdf') => Promise<InvestigationReportView | null>;
  downloadEvidence: (item: EvidencePublic, reason?: string) => Promise<void>;
}

const CaseContext = createContext<CaseContextType>({
  items: [],
  metrics: { totalInvestigations: 0, malwareIdentified: 0, activeCases: 0, reportsGenerated: 0 },
  selected: null,
  setSelected: () => {},
  selectInvestigationById: async () => null,
  evidence: [],
  findings: [],
  metadata: null,
  permissions: null,
  components: null,
  certificates: null,
  resources: null,
  code: null,
  evasion: null,
  libraries: null,
  runtime: null,
  graph: null,
  replay: null,
  iocs: [],
  mitre: null,
  insights: null,
  reports: [],
  dna: null,
  similar: null,
  events: [],
  busy: false,
  error: null,
  message: null,
  setError: () => {},
  setMessage: () => {},
  refreshList: async () => {},
  refreshSelected: async () => {},
  uploadApk: async () => '',
  queueStatic: async () => {},
  queueCode: async () => {},
  queueRuntime: async () => {},
  queueExploration: async () => {},
  triggerEnrichment: async () => {},
  generateReport: async () => null,
  downloadEvidence: async () => {},
});

export function useCase() {
  return useContext(CaseContext);
}

export function CaseProvider({ children }: { children: ReactNode }) {
  const { tokens, callApi, isAuthenticated } = useAuth();

  const [items, setItems] = useState<Investigation[]>([]);
  const [selected, setSelected] = useState<Investigation | null>(null);

  const [evidence, setEvidence] = useState<EvidencePublic[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [metadata, setMetadata] = useState<StaticView<ApkMetadata> | null>(null);
  const [permissions, setPermissions] = useState<StaticView<PermissionItem[]> | null>(null);
  const [components, setComponents] = useState<StaticView<ComponentItem[]> | null>(null);
  const [certificates, setCertificates] = useState<CertificateView | null>(null);
  const [resources, setResources] = useState<ResourceView | null>(null);
  const [code, setCode] = useState<CodeView | null>(null);
  const [evasion, setEvasion] = useState<StaticView<CodeHit[]> | null>(null);
  const [libraries, setLibraries] = useState<LibraryView | null>(null);
  const [runtime, setRuntime] = useState<RuntimeView | null>(null);
  const [graph, setGraph] = useState<UIGraphView | null>(null);
  const [replay, setReplay] = useState<UIReplayView | null>(null);
  const [iocs, setIocs] = useState<IOCView[]>([]);
  const [mitre, setMitre] = useState<MITREAttackView | null>(null);
  const [insights, setInsights] = useState<AIInsightsView | null>(null);
  const [reports, setReports] = useState<InvestigationReportView[]>([]);
  const [dna, setDna] = useState<DNAProfileView | null>(null);
  const [similar, setSimilar] = useState<SimilarSampleView | null>(null);
  const [events, setEvents] = useState<ProgressEventItem[]>([]);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  // 1. Fetch live investigations list
  const refreshList = useCallback(async () => {
    if (!isAuthenticated) return;
    try {
      const list = await callApi<Investigation[]>('/api/v1/investigations?limit=50');
      setItems(list || []);
      if (!selected && list && list.length > 0) {
        setSelected(list[0]);
      }
    } catch (err) {
      // Don't overwrite error on passive polling failure
    }
  }, [callApi, isAuthenticated, selected]);

  useEffect(() => {
    if (isAuthenticated) {
      void refreshList();
    }
  }, [isAuthenticated, refreshList]);

  // 2. Multi-fetch all forensic data for the selected investigation
  const fetchSelectedData = useCallback(async (inv: Investigation) => {
    try {
      const path = `/api/v1/investigations/${inv.id}`;
      const [
        current,
        artifacts,
        results,
        identity,
        perms,
        comps,
        certs,
        res,
        codeResult,
        evasionResult,
        libraryResult,
        runtimeResult,
        graphResult,
        replayResult,
        iocsResult,
        mitreResult,
        insightsResult,
        reportsResult,
        dnaResult,
        similarResult,
      ] = await Promise.all([
        callApi<Investigation>(path).catch(() => inv),
        callApi<EvidencePublic[]>(`${path}/evidence`).catch(() => []),
        callApi<Finding[]>(`${path}/findings`).catch(() => []),
        callApi<StaticView<ApkMetadata>>(`${path}/metadata`).catch(() => null),
        callApi<StaticView<PermissionItem[]>>(`${path}/permissions`).catch(() => null),
        callApi<StaticView<ComponentItem[]>>(`${path}/components`).catch(() => null),
        callApi<CertificateView>(`${path}/certificates`).catch(() => null),
        callApi<ResourceView>(`${path}/resources`).catch(() => null),
        callApi<CodeView>(`${path}/code`).catch(() => null),
        callApi<StaticView<CodeHit[]>>(`${path}/evasion`).catch(() => null),
        callApi<LibraryView>(`${path}/libraries`).catch(() => null),
        callApi<RuntimeView>(`${path}/timeline`).catch(() => null),
        callApi<UIGraphView>(`${path}/ui-graph`).catch(() => null),
        inv.latest_run_id
          ? callApi<UIReplayView>(`${path}/replay/${inv.latest_run_id}`).catch(() => null)
          : Promise.resolve(null),
        callApi<IOCView[]>(`${path}/iocs`).catch(() => []),
        callApi<MITREAttackView>(`${path}/mitre`).catch(() => null),
        callApi<AIInsightsView>(`${path}/ai-insights`).catch(() => null),
        callApi<InvestigationReportView[]>(`${path}/reports`).catch(() => []),
        callApi<DNAProfileView>(`${path}/dna`).catch(() => null),
        callApi<SimilarSampleView>(`${path}/similar`).catch(() => null),
      ]);

      setSelected(current);
      setEvidence(artifacts);
      setFindings(results);
      setMetadata(identity);
      setPermissions(perms);
      setComponents(comps);
      setCertificates(certs);
      setResources(res);
      setCode(codeResult);
      setEvasion(evasionResult);
      setLibraries(libraryResult);
      setRuntime(runtimeResult);
      setGraph(graphResult);
      setReplay(replayResult);
      setIocs(iocsResult);
      setMitre(mitreResult);
      setInsights(insightsResult);
      setReports(reportsResult);
      setDna(dnaResult);
      setSimilar(similarResult);
      setItems((prev) => prev.map((item) => (item.id === current.id ? current : item)));
    } catch (caught) {
      // Keep existing data on error
    }
  }, [callApi]);

  const refreshSelected = useCallback(async () => {
    if (selected && isAuthenticated) {
      await fetchSelectedData(selected);
    }
  }, [selected, isAuthenticated, fetchSelectedData]);

  // Periodic 5s polling for selected case updates
  useEffect(() => {
    if (!selected || !isAuthenticated) return;
    void fetchSelectedData(selected);
    const timer = window.setInterval(() => {
      void fetchSelectedData(selected);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [selected?.id, isAuthenticated, fetchSelectedData]);

  // 3. Real-time SSE streaming for live pipeline progress events
  useEffect(() => {
    if (!selected || !tokens?.access_token) return;
    const controller = new AbortController();
    const consume = async () => {
      try {
        const response = await fetch(`/api/v1/investigations/${selected.id}/events`, {
          headers: { Authorization: `Bearer ${tokens.access_token}` },
          signal: controller.signal,
        });
        if (!response.ok || !response.body) return;
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        while (!controller.signal.aborted) {
          const next = await reader.read();
          if (next.done) break;
          buffer += decoder.decode(next.value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() || '';
          for (const frame of frames) {
            const data = frame.split('\n').find((line) => line.startsWith('data: '));
            if (data) {
              try {
                const parsed = JSON.parse(data.slice(6));
                setEvents((prev) => [...prev.slice(-29), parsed]);
              } catch {
                // Ignore malformed event frame
              }
            }
          }
        }
      } catch {
        // Polling remains active
      }
    };
    void consume();
    return () => controller.abort();
  }, [selected?.id, tokens?.access_token]);

  // Select an investigation by ID or Case ID
  const selectInvestigationById = useCallback(async (id: string): Promise<Investigation | null> => {
    if (!isAuthenticated) return null;
    try {
      const full = await callApi<Investigation>(`/api/v1/investigations/${id}`);
      setSelected(full);
      setEvents([]);
      await fetchSelectedData(full);
      return full;
    } catch {
      // Check in memory list
      const matched = items.find((i) => i.id === id || i.case_id === id);
      if (matched) {
        setSelected(matched);
        await fetchSelectedData(matched);
        return matched;
      }
      return null;
    }
  }, [callApi, isAuthenticated, items, fetchSelectedData]);

  // 4. Action Handlers matching core.tsx
  const uploadApk = async (file: File, title: string): Promise<string> => {
    setBusy(true);
    setError(null);
    setMessage('Validating, encrypting, and storing specimen in MinIO…');
    try {
      const form = new FormData();
      form.append('file', file);
      form.append('title', title || file.name);

      const result = await callApi<{ investigation_id: string; sha256: string }>('/api/v1/apks', {
        method: 'POST',
        body: form,
        headers: { 'Idempotency-Key': crypto.randomUUID() },
      });

      setMessage(`Intake, structural and code inspection queued for SHA-256 ${result.sha256}.`);
      await refreshList();
      const newInv = await callApi<Investigation>(`/api/v1/investigations/${result.investigation_id}`);
      setSelected(newInv);
      await fetchSelectedData(newInv);
      return result.investigation_id;
    } catch (caught) {
      const msg = caught instanceof Error ? caught.message : 'Upload failed';
      setError(msg);
      throw new Error(msg);
    } finally {
      setBusy(false);
    }
  };

  const queueStatic = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await callApi(`/api/v1/investigations/${selected.id}/static`, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID() },
      });
      setMessage('Static inspection queued.');
      await refreshSelected();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not queue static scan');
    } finally {
      setBusy(false);
    }
  };

  const queueCode = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await callApi(`/api/v1/investigations/${selected.id}/code`, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID() },
      });
      setMessage('Code inspection queued.');
      await refreshSelected();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not queue code scan');
    } finally {
      setBusy(false);
    }
  };

  const queueRuntime = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await callApi(`/api/v1/investigations/${selected.id}/dynamic`, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID() },
      });
      setMessage('Isolated runtime job queued.');
      await refreshSelected();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not queue isolated run');
    } finally {
      setBusy(false);
    }
  };

  const queueExploration = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await callApi(`/api/v1/investigations/${selected.id}/explorations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ strategy: 'model_guided', action_budget: 30 }),
      });
      setMessage('UI exploration queued. Model-guided traversal starting.');
      await refreshSelected();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not queue exploration');
    } finally {
      setBusy(false);
    }
  };

  const triggerEnrichment = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await callApi(`/api/v1/investigations/${selected.id}/enrich`, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID() },
      });
      setMessage('Threat intelligence enrichment & ATT&CK mapping queued.');
      await refreshSelected();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Could not queue threat enrichment');
    } finally {
      setBusy(false);
    }
  };

  const generateReport = async (
    type: 'executive' | 'technical',
    fmt: 'html' | 'markdown' | 'json' | 'pdf'
  ): Promise<InvestigationReportView | null> => {
    if (!selected) return null;
    setBusy(true);
    setError(null);
    try {
      const rep = await callApi<InvestigationReportView>(`/api/v1/investigations/${selected.id}/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ report_type: type, format: fmt }),
      });
      setMessage(`Generated ${type} report '${rep.title}' with risk score ${rep.risk_score}/100.`);
      setReports((prev) => [rep, ...prev.filter((r) => r.id !== rep.id)]);
      return rep;
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Report generation failed');
      return null;
    } finally {
      setBusy(false);
    }
  };

  const downloadEvidence = async (item: EvidencePublic, reason?: string) => {
    try {
      const headers: Record<string, string> = { Accept: 'application/octet-stream' };
      if (item.kind === 'static_manifest' || item.kind === 'code_sources') {
        const trimmed = (reason || '').trim();
        if (trimmed.length < 8) {
          setError('Sensitive source export requires an authorized rationale of at least 8 characters.');
          return;
        }
        headers['X-Sensitive-Export-Reason'] = trimmed;
      }
      const blob = await callApi<Blob>(`/api/v1/evidence/${item.id}/download`, { headers });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `evidence-${item.id}${
        item.mime === 'application/xml'
          ? '.xml'
          : item.mime === 'application/json'
          ? '.json'
          : item.mime === 'application/zip'
          ? '.zip'
          : '.apk'
      }`;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Download failed');
    }
  };

  // 5. Dynamic live metrics computed from database
  const metrics: CaseMetrics = {
    totalInvestigations: items.length,
    malwareIdentified: items.filter((c: any) => {
      const sev = (c.risk_severity || '').toLowerCase();
      const score = typeof c.risk_score === 'number' ? c.risk_score : null;
      return sev === 'high' || sev === 'critical' || (score !== null && score >= 65);
    }).length,
    activeCases: items.filter(
      (c) => c.status === 'queued' || c.status === 'intake' || c.status === 'static' || c.status === 'dynamic' || c.status === 'correlation'
    ).length,
    reportsGenerated: reports.length || items.filter((c) => (c.status as string) === 'reported' || (c.status as string) === 'completed' || (c.status as string) === 'scored').length,
  };

  return (
    <CaseContext.Provider
      value={{
        items,
        metrics,
        selected,
        setSelected,
        selectInvestigationById,
        evidence,
        findings,
        metadata,
        permissions,
        components,
        certificates,
        resources,
        code,
        evasion,
        libraries,
        runtime,
        graph,
        replay,
        iocs,
        mitre,
        insights,
        reports,
        dna,
        similar,
        events,
        busy,
        error,
        message,
        setError,
        setMessage,
        refreshList,
        refreshSelected,
        uploadApk,
        queueStatic,
        queueCode,
        queueRuntime,
        queueExploration,
        triggerEnrichment,
        generateReport,
        downloadEvidence,
      }}
    >
      {children}
    </CaseContext.Provider>
  );
}
