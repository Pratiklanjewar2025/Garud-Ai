export type UUID = string;
export type ObservationKind = 'static' | 'observed' | 'inferred' | 'external';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type InvestigationStatus = 'queued' | 'intake' | 'static' | 'dynamic' | 'correlation' | 'scored' | 'reported' | 'partial' | 'failed' | 'cancelled';

export interface Investigation {
  schema_version: '1.0.0';
  id: UUID;
  case_id: UUID;
  sample_id: UUID;
  latest_run_id: UUID | null;
  status: InvestigationStatus;
  coverage_status: 'not_run' | 'partial' | 'complete' | 'unknown';
  created_at: string;
  updated_at: string;
}

export interface Finding {
  schema_version: '1.0.0';
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  rule_id: string;
  title: string;
  observation_kind: ObservationKind;
  status: 'supported' | 'hypothesis' | 'retracted';
  severity: Severity;
  confidence: number;
  evidence_ids: UUID[];
  tool_version: string;
  created_at: string;
  limitations: string[];
  explanation: string;
}

export interface EvidencePublic {
  schema_version: '1.0.0';
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  kind: string;
  observation_kind: ObservationKind;
  sha256: string;
  byte_length: number;
  mime: string;
  source_tool: string;
  tool_version: string;
  source_locator: Record<string, string | number | boolean>;
  chain_event_id: UUID | null;
  validation_result: 'verified' | 'unverified' | 'failed';
  created_at: string;
}

export interface Envelope<T> { data: T; meta: { trace_id: string } }

export async function apiGet<T>(path: string, token: string): Promise<T> {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token}`, 'X-Request-ID': crypto.randomUUID() },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.message || `Request failed (${response.status})`);
  }
  const envelope = (await response.json()) as Envelope<T>;
  return envelope.data;
}
