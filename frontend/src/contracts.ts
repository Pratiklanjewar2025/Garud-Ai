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
  source_locator?: { file: string; line?: number; sha256?: string } | null;
}

export interface StaticView<T> {
  schema_version: '1.0.0';
  status: 'pending' | 'completed' | 'partial' | 'failed' | 'unsupported' | 'skipped';
  reason?: string | null;
  items: T;
  gaps?: string[];
  evidence_ids?: UUID[];
}
export interface ApkMetadata {
  package_name: string | null;
  label: string;
  version_name: string | null;
  version_code: string | null;
  min_sdk: string | null;
  target_sdk: string | null;
  size_bytes: number;
  debuggable: boolean;
  allow_backup: string | null;
  uses_cleartext_traffic: string | null;
  network_security_config: string | null;
  tool_version: string;
}
export interface PermissionItem { name: string; category: string; sensitive: boolean; max_sdk: string | null; source: { file: string; line: number } }
export interface ComponentItem { kind: string; name: string; exported: boolean | null; permission: string | null; intent_filters: Array<{ actions: string[]; categories: string[] }>; source: { file: string; line: number } }
export interface CertificateItem { id: UUID; fingerprint_sha256: string; subject: string; issuer: string; scheme: string; verification_status: 'valid' | 'invalid' | 'unknown'; valid_from: string | null; valid_until: string | null; evidence_ids: UUID[] }
export interface CertificateView { status: StaticView<unknown>['status']; verification: { status: string; schemes?: Record<string, boolean>; reason?: string | null; lineage?: string }; items: CertificateItem[]; gaps: string[] }
export interface ResourceItem { path: string; sha256: string; bytes: number; indicator_count: number; layout: boolean; is_network_config: boolean }
export interface IndicatorItem { kind: string; display: string; value_sha256: string; source: { file: string; line?: number; offset?: number; sha256?: string } }
export interface ResourceView { status: StaticView<unknown>['status']; items: { files?: ResourceItem[]; branding_review?: string; branding_cues?: Array<{file:string;line:number}>; permission_rationale_candidates?: Array<{file:string;line:number}>; network_security?: Array<{file:string;cleartext_flags:string[];trust_anchors:string[];debug_overrides:boolean}> }; indicators: IndicatorItem[]; gaps: string[]; evidence_ids: UUID[] }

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
