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
  status: 'pending' | 'running' | 'completed' | 'partial' | 'failed' | 'unsupported' | 'skipped';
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

export interface CodeHit { rule_id: string; title: string; severity: Severity; confidence: number; explanation: string; limitations: string[]; source: { file: string; line?: number; sha256?: string }; assertion: 'capability' | 'indicator' | 'inventory' }
export interface DecompilerStatus { status: string; reason: string | null; seconds: number; version: string }
export interface CodeView extends StaticView<CodeHit[]> { decompilers: Record<string, DecompilerStatus>; vulnerability_status: string; source_mapping: Array<{ file: string; sha256: string; bytes: number }> }
export interface LibraryCandidate { id: UUID; name: string; purl: string | null; version: string | null; license: string | null; detection_confidence: number; source_locator: { file: string; sha256?: string }; source_confidence: string; evidence_ids: UUID[] }
export interface NativeLibrary { path: string; sha256: string; bytes: number; machine: string; bits: number; suspicious_imports: string[] }
export interface LibraryView extends StaticView<LibraryCandidate[]> { native_libraries: NativeLibrary[]; vulnerabilities: Array<{ library: string; purl: string; version: string; vuln_id: string; source_url: string }>; vulnerability_status: string }

export interface RuntimeEvent { id: UUID; event_type: string; timestamp: string; source: string; observation_kind: 'observed'; payload: Record<string, unknown>; evidence_ids: UUID[] }
export interface NetworkObservation { id: UUID; timestamp: string; protocol: string; destination_ip: string | null; destination_port: number | null; dns_name: string | null; http_metadata: Record<string, string>; evidence_ids: UUID[] }
export interface RuntimeView { status: StaticView<unknown>['status'] | 'leased'; reason: string | null; runner_available: boolean; coverage: Record<string, 'observed' | 'unavailable' | 'unknown'>; gaps: string[]; install_status: string; launch_status: string; events: RuntimeEvent[]; network: NetworkObservation[] }

export interface UIElementView {
  resource_id: string | null;
  class_name: string;
  text: string | null;
  content_desc?: string | null;
  bounds: [number, number, number, number];
  clickable: boolean;
  editable: boolean;
  sensitive: boolean;
  guards: string[];
}

export interface UIStateView {
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  state_hash: string;
  activity: string;
  role: string;
  screenshot_evidence_id: UUID | null;
  ui_xml_evidence_id: UUID | null;
  captured_at: string;
  coverage_status: string;
  structure_summary: {
    role: string;
    total_elements: number;
    clickable_elements: number;
    editable_inputs: number;
    sensitive_fields: number;
    guards: string[];
    has_sensitive_inputs: boolean;
  };
  elements: UIElementView[];
  is_launcher: boolean;
  is_exported: boolean;
}

export interface UITransitionView {
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  source_state_id: UUID;
  target_state_id: UUID;
  action: {
    action_type: string;
    target_resource_id?: string | null;
    target_class?: string | null;
    target_text?: string | null;
    value?: string | null;
    timestamp: string;
  };
  event_range: {
    start_time: string;
    end_time: string;
    behavior_event_ids: UUID[];
    network_observation_ids: UUID[];
  };
  created_at: string;
}

export interface UIGraphView {
  schema_version: '1.0.0';
  case_id: UUID;
  run_id: UUID;
  sample_id: UUID;
  status: StaticView<unknown>['status'];
  reason: string | null;
  root_state_id: UUID | null;
  screens_visited: number;
  screens_attempted: number;
  transitions_count: number;
  budget: { max_actions: number; max_depth: number; timeout_seconds: number };
  coverage: { visited_activities: number; total_activities: number; coverage_percentage: number };
  states: UIStateView[];
  transitions: UITransitionView[];
  gaps: string[];
}

export interface UIReplayStep {
  step_no: number;
  transition_id: UUID;
  source_state_id: UUID;
  target_state_id: UUID;
  source_activity: string;
  target_activity: string;
  action: {
    type: string;
    target_resource_id?: string | null;
    target_text?: string | null;
    value_redacted: boolean;
  };
  status: string;
}

export interface UIReplayView {
  schema_version: '1.0.0';
  case_id: UUID;
  run_id: UUID;
  sample_id: UUID;
  status: string;
  reproducible: boolean;
  initial_state_id: UUID | null;
  final_state_id: UUID | null;
  steps_count: number;
  steps: UIReplayStep[];
  environment: Record<string, unknown>;
  deviations: string[];
  gaps: string[];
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

export interface ThreatFeedEnrichment {
  verdict: 'clean' | 'suspicious' | 'malicious' | 'unknown';
  confidence: number;
  threat_family?: string | null;
  threat_type?: string | null;
  tags?: string[];
  attribution_note?: string;
  provider: string;
}

export interface IOCView {
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  kind: 'domain' | 'url' | 'ip' | 'hash' | 'certificate';
  canonical_value: string;
  source_kind: 'static' | 'observed' | 'inferred';
  verification_status: 'verified' | 'unverified' | 'failed';
  first_seen: string;
  evidence_ids?: UUID[];
  enrichment?: ThreatFeedEnrichment;
}

export interface MITRETechniqueView {
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: number;
  supporting_finding_ids: UUID[];
  evidence_ids: UUID[];
  analyst_rationale: string;
}

export interface MITREAttackView {
  schema_version: '1.0.0';
  case_id: UUID;
  run_id: UUID;
  corpus_version: string;
  tactics_count: number;
  techniques_count: number;
  techniques: MITRETechniqueView[];
  gaps: string[];
}

export interface MITRECorpusTactic {
  id: string;
  name: string;
  description: string;
}

export interface MITRECorpusTechnique {
  technique_id: string;
  technique_name: string;
  tactic: string;
  tactic_id?: string;
  keywords: string[];
  min_confidence: number;
  rationale_template: string;
}

export interface MITRECorpusView {
  schema_version: string;
  corpus_version: string;
  generated_at?: string;
  publisher: string;
  total_tactics: number;
  total_techniques: number;
  tactics: MITRECorpusTactic[];
  techniques: MITRECorpusTechnique[];
}

export interface AIHypothesis {
  hypothesis: string;
  confidence: number;
  supporting_finding_ids: string[];
  threat_family?: string;
}

export interface AIInsightsView {
  model_used: string;
  is_llm_generated: boolean;
  risk_score?: number;
  risk_severity?: 'info' | 'low' | 'medium' | 'high' | 'critical';
  executive_summary: string;
  technical_summary: string;
  hypotheses: AIHypothesis[];
  mitigation_recommendations: string[];
}

export interface InvestigationReportView {
  schema_version: '1.0.0';
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  sample_id: UUID;
  report_type: 'executive' | 'technical';
  format: 'html' | 'markdown' | 'json';
  title: string;
  risk_score: number;
  risk_severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  summary: string;
  executive_summary: string;
  ai_insights: AIInsightsView;
  attack_matrix: MITREAttackView;
  ioc_summary: { total: number; items: IOCView[] };
  limitations: string[];
  evidence_manifest: Array<{ name: string; points: number }>;
  created_at: string;
}

export interface DNAProfileView {
  schema_version: '1.0.0';
  id: UUID;
  case_id: UUID;
  run_id: UUID;
  sample_id: UUID;
  sample_sha256: string;
  profile_version: string;
  dimensions: number;
  feature_vector: number[];
  feature_map: {
    package_name?: string;
    version_name?: string;
    declared_permissions?: string[];
    sensitive_permissions?: string[];
    code_rules?: string[];
    native_architectures?: string[];
    suspicious_native_imports?: string[];
    certificates?: Array<{ fingerprint_sha256?: string; subject?: string; issuer?: string }>;
    mitre_tactics?: string[];
    mitre_techniques?: string[];
    ioc_summary?: {
      malicious_domains?: number;
      suspicious_domains?: number;
      malicious_ips?: number;
      threat_families?: string[];
    };
    digital_twin_guards?: string[];
    summary_tags?: string[];
  };
  availability_mask: {
    permissions: boolean;
    code_rules: boolean;
    native_libraries: boolean;
    signing_certificates: boolean;
    resources: boolean;
    threat_intel_iocs: boolean;
    mitre_attack: boolean;
    digital_twin: boolean;
    runtime_telemetry: boolean;
  };
  created_at: string;
  updated_at: string;
}

export interface SimilarSampleItem {
  sample_id: UUID;
  case_id: UUID;
  run_id: UUID;
  sample_sha256: string;
  package_name: string;
  similarity_score: number;
  similarity_percentage: number;
  relationship_type: 'EXACT_MATCH' | 'LIKELY_VARIANT' | 'RELATED_CAPABILITY' | 'DISTANT_OR_UNRELATED';
  is_exact_match: boolean;
  feature_contributions: {
    permissions: number;
    code_capabilities: number;
    certificate_lineage: number;
    native_binaries: number;
    threat_and_mitre: number;
  };
  shared_features: string[];
  differing_features: string[];
  historical_verdict: string;
  threat_family?: string | null;
  similarity_verdict_note: string;
}

export interface SimilarSampleView {
  schema_version: '1.0.0';
  target_case_id: UUID;
  target_run_id: UUID;
  target_sample_sha256: string;
  total_candidates_searched: number;
  similar_samples: SimilarSampleItem[];
  generated_at: string;
}

export interface FindingReviewView {
  schema_version: '1.0.0';
  id: UUID;
  finding_id: UUID;
  case_id: UUID;
  sample_id: UUID;
  analyst_id: UUID;
  analyst_email?: string;
  verdict: 'confirmed' | 'false_positive' | 'suspicious' | 'under_review';
  is_false_positive: boolean;
  hypothesis?: string | null;
  notes: string;
  revision: number;
  created_at: string;
  updated_at: string;
}

export interface AIClaim {
  claim_id: string;
  agent_node: string;
  statement: string;
  evidence_status: 'factual' | 'inferred' | 'hypothesized' | 'unsupported';
  cited_evidence_ids: string[];
  cited_finding_ids: string[];
  uncertainty?: string;
}

export interface ThreatAttribution {
  threat_actor: string;
  actor_name: string;
  confidence_level: 'high' | 'medium' | 'low' | 'unknown';
  confidence_score: number;
  supporting_evidence: string[];
  conflicting_evidence: string[];
  attribution_caveats: string[];
  known_associated_families: string[];
}

export interface CampaignInvestigationLink {
  investigation_id: string;
  case_id?: string;
  package_name: string;
  sample_sha256?: string;
  similarity_score: number;
  relationship: string;
  shared_indicators: string[];
}

export interface CampaignCorrelation {
  campaign_name: string;
  is_clustered: boolean;
  linked_investigations: CampaignInvestigationLink[];
  shared_c2_indicators: string[];
  shared_certificates: string[];
}

export interface RAGCitation {
  doc_id: string;
  doc_type: string;
  title: string;
  relevance_score?: number;
  snippet?: string;
}

export interface AIInvestigationView {
  id: string;
  investigation_id: string;
  case_id: string;
  run_id: string;
  status: string;
  orchestrator_plan: {
    tasks?: string[];
    execution_order?: string[];
    blind_spots?: string[];
  };
  claims: AIClaim[];
  threat_attribution: ThreatAttribution;
  campaign_correlation: CampaignCorrelation;
  rag_citations: RAGCitation[];
  model_provenance: {
    model_name: string;
    fallback_used: boolean;
    execution_time_ms: number;
    unsupported_claim_rate?: number;
  };
}

export interface InvestigationQAView {
  id: string;
  investigation_id: string;
  case_id: string;
  question: string;
  answer: string;
  cited_evidence_ids: string[];
  cited_finding_ids: string[];
  confidence: number;
  claims?: Array<{ statement: string; evidence_status: string; citations: string[] }>;
}

export interface CampaignClusterGraph {
  investigation_id: string;
  case_id: string;
  total_clusters: number;
  clusters: Array<{
    cluster_id: string;
    cluster_name: string;
    confidence: number;
    member_count: number;
    shared_infrastructure: {
      domains: string[];
      ips: string[];
      certificates: string[];
    };
    attributed_threat_actor: string;
  }>;
  graph_nodes: Array<{ id: string; label: string; node_type: string }>;
  graph_edges: Array<{ source: string; target: string; relationship: string; confidence: number }>;
}

export interface RiskFactor {
  category: 'permissions' | 'capabilities' | 'threat_intel' | 'exfiltration' | 'evasion';
  name: string;
  points: number;
  max_points: number;
  weight: number;
  explanation: string;
  evidence_ids: string[];
  finding_ids?: string[];
}

export interface ExfiltrationHypothesis {
  hypothesis_status: 'confirmed_overlap' | 'potential_overlap' | 'no_exfiltration_observed' | 'unsupported';
  sensitive_sources: string[];
  network_sinks: string[];
  tls_encrypted: boolean;
  overlapping_flow: boolean;
  summary: string;
  evidence_ids: string[];
}

export interface ConfidenceBreakdown {
  static_coverage: number;
  code_coverage: number;
  runtime_coverage: number;
  intel_coverage: number;
  notes: string[];
}

export interface AnalystOverride {
  analyst_id: string;
  previous_score: number;
  override_score: number;
  previous_severity: string;
  override_severity: string;
  justification: string;
  timestamp: string;
}

export interface ExplainableRisk {
  schema_version: '1.0.0';
  investigation_id: string;
  case_id: string;
  run_id: string;
  risk_score: number;
  severity: Severity;
  completeness_score: number;
  confidence: number;
  factors: RiskFactor[];
  exfiltration_hypothesis: ExfiltrationHypothesis;
  confidence_breakdown: ConfidenceBreakdown;
  analyst_overrides: AnalystOverride[];
  model_version: string;
  created_at: string;
}

export interface CampaignMember {
  investigation_id: string;
  case_id: string;
  sample_id: string;
  sample_sha256: string;
  package_name: string;
  role: 'seed' | 'variant' | 'infrastructure_match' | 'correlated';
  correlation_score: number;
  evidence_ids: string[];
}

export interface CampaignDetails {
  cluster_id: string;
  cluster_name: string;
  cluster_type: 'shared_c2' | 'shared_cert' | 'dna_lineage' | 'multi_vector';
  threat_actor: string;
  actor_name: string;
  confidence: number;
  shared_infrastructure: {
    domains: string[];
    ips: string[];
    certificates: string[];
  };
  member_count: number;
  members: CampaignMember[];
  graph_nodes: Array<{ id: string; label: string; node_type: string }>;
  graph_edges: Array<{ source: string; target: string; relationship: string; confidence: number }>;
  created_at: string;
  updated_at: string;
}

export interface InvestigationCampaignsResponse {
  investigation_id: string;
  campaigns_count: number;
  campaigns: Array<{
    cluster_id: string;
    name: string;
    cluster_type: string;
    threat_actor: string;
    actor_name: string;
    confidence: number;
    member_count: number;
    membership_role: string;
    similarity_weight: number;
    evidence_ids: string[];
    shared_infrastructure: {
      domains: string[];
      ips: string[];
      certificates: string[];
    };
  }>;
  graph_edges: Array<{
    source: string;
    target: string;
    source_type: string;
    target_type: string;
    relationship: string;
    confidence: number;
    uncertainty: number;
    evidence_ids: string[];
  }>;
}

export interface RiskOverridePayload {
  override_score: number;
  override_severity: Severity;
  justification: string;
}

// --- Phase 10: Forensic Chain, Differential Runs, & Coverage Matrix ---

export interface CustodyEvent {
  event_id: string;
  occurred_at: string;
  actor_id: string;
  action: string;
  artifact_id: string | null;
  artifact_kind: string | null;
  before_hash: string;
  after_hash: string;
  previous_event_digest: string | null;
  event_digest: string;
  environment_fingerprint: Record<string, any>;
  tool_versions: Record<string, any>;
  signature_valid: boolean;
}

export interface CustodyChain {
  investigation_id: string;
  case_id: string;
  sample_sha256: string;
  chain_status: 'verified' | 'tampered' | 'incomplete';
  verified_events_count: number;
  tampered_events_count: number;
  custody_events: CustodyEvent[];
  violations: Array<{ event_id: string; reason: string }>;
}

export interface DifferenceItem {
  category: string;
  item: string;
  present_in_a: boolean;
  present_in_b: boolean;
  significance: 'benign_divergence' | 'suspected_evasion' | 'untriggered_behavior' | 'environmental_limitation';
  contextual_evidence: string;
}

export interface EvasionAssessment {
  suspected_evasion_count: number;
  untriggered_behavior_count: number;
  confirmed_anti_emulation: boolean;
  summary: string;
  caveats: string[];
}

export interface DifferentialRun {
  investigation_id: string;
  case_id: string;
  comparison_profile: string;
  run_a_id: string;
  run_b_id: string | null;
  status: 'completed' | 'partial' | 'unsupported';
  differences: DifferenceItem[];
  evasion_assessment: EvasionAssessment;
  environment_notes: Record<string, any>;
}

export interface MetricItem {
  attempted: number;
  succeeded: number;
  failed: number;
  unsupported: number;
  percentage: number;
}

export interface CoverageMetrics {
  static_rule_coverage: MetricItem;
  api_access_coverage: MetricItem;
  sandbox_execution_coverage: MetricItem;
  ui_state_coverage: MetricItem;
  capture_completeness: MetricItem;
}

export interface FailedStage {
  stage: string;
  state: string;
  reason: string;
  safety_verdict: string;
}

export interface RecommendedCheck {
  rank: number;
  check_id: string;
  title: string;
  description: string;
  expected_evidence_gain: 'high' | 'medium' | 'low';
  safety_tier: 'safe_offline' | 'requires_isolated_kvm' | 'requires_live_telemetry';
  prerequisites: string[];
}

export interface CoverageMatrix {
  investigation_id: string;
  case_id: string;
  run_id: string;
  coverage_percentage: number;
  denominator_definition: string;
  metrics: CoverageMetrics;
  failed_stages: FailedStage[];
  unavailable_instrumentation: string[];
  next_recommended_checks: RecommendedCheck[];
}

export interface ReplayManifest {
  manifest_id: string;
  investigation_id: string;
  case_id?: string;
  run_id: string;
  apk_sha256: string;
  emulator_image: string;
  analysis_profile: string;
  ruleset_version: string;
  seed: number;
  recorded_actions_count: number;
  actions: any[];
  report_generation_inputs: Record<string, any>;
  status: 'recorded' | 'queued' | 'replaying' | 'completed' | 'unsupported';
  reproducible: boolean;
  deviations: any[];
  task_id?: string;
  created_at: string;
}

export interface VerifyExportResult {
  valid: boolean;
  tampered: boolean;
  manifest_version?: string;
  case_id?: string;
  investigation_id?: string;
  sample_sha256?: string;
  verified_files_count: number;
  total_files_count?: number;
  tampered_files?: Array<{ path: string; expected_sha256?: string; actual_sha256?: string; reason: string }>;
  verified_files?: string[];
  reason?: string;
}

export interface ThreatFeedIndicator {
  id: string;
  provider: string;
  indicator_type: string;
  indicator_value: string;
  threat_family?: string;
  threat_type?: string;
  severity: string;
  confidence: number;
  tags: string[];
  feed_version: string;
  raw_metadata: Record<string, any>;
  first_seen?: string;
  last_seen?: string;
}

export interface ThreatFeedStatus {
  total_indicators: number;
  providers: Record<string, { count: number; latest_indicator?: string | null }>;
  indicator_types: Record<string, number>;
  last_sync?: string | null;
  latest_sync_runs: Array<{
    id: string;
    provider: string;
    status: string;
    indicators_added: number;
    indicators_updated: number;
    total_indicators: number;
    duration_seconds: number;
    error_message?: string | null;
    created_at?: string | null;
    completed_at?: string | null;
  }>;
}

export interface ThreatFeedMatchesResponse {
  schema_version: string;
  investigation_id: string;
  matches_count: number;
  matches: ThreatFeedIndicator[];
}

export interface ThreatMemoryVariant {
  memory_id: string;
  investigation_id: string;
  case_id: string;
  sample_sha256: string;
  package_name: string;
  malware_family?: string;
  threat_actor?: string;
  verdict: string;
  confidence: number;
  similarity: number;
  is_known_variant: boolean;
  behavioral_traits: string[];
  analyst_notes: string;
  source_trigger: string;
  created_at?: string | null;
}

export interface ThreatMemorySummary {
  schema_version: string;
  investigation_id: string;
  is_committed: boolean;
  committed_entry?: {
    id: string;
    sample_sha256: string;
    package_name: string;
    malware_family?: string;
    threat_actor?: string;
    verdict: string;
    confidence: number;
    behavioral_traits: string[];
    analyst_notes: string;
    source_trigger: string;
    created_at?: string | null;
  } | null;
  known_variant_detected: boolean;
  variants: ThreatMemoryVariant[];
}

export interface ComparisonSummary {
  verdict: string;
  similarity_score: number;
  relationship_type: string;
  risk_delta: number;
  critical_differences_count: number;
  narrative: string;
}

export interface MetadataDiff {
  base: {
    package_name?: string;
    version_name?: string;
    version_code?: string;
    min_sdk?: string;
    target_sdk?: string;
    size_bytes?: number;
    sha256?: string;
  };
  target: {
    package_name?: string;
    version_name?: string;
    version_code?: string;
    min_sdk?: string;
    target_sdk?: string;
    size_bytes?: number;
    sha256?: string;
  };
  changed_fields: Array<{
    field: string;
    base_value: any;
    target_value: any;
    is_critical: boolean;
  }>;
  size_delta_bytes: number;
}

export interface PermissionsDiff {
  shared_count: number;
  added_count: number;
  removed_count: number;
  shared: string[];
  added: string[];
  removed: string[];
  dangerous_delta: number;
}

export interface ComponentsDiff {
  shared_count: number;
  added_count: number;
  removed_count: number;
  shared: string[];
  added: string[];
  removed: string[];
  exported_delta: number;
}

export interface DNASimilarityDiff {
  similarity_score: number;
  relationship_type: string;
  shared_features: string[];
  differing_features: string[];
  vector_dimensions: number;
}

export interface CodeEvasionDiff {
  base_evasion_count: number;
  target_evasion_count: number;
  base_evasion_rules: string[];
  target_evasion_rules: string[];
  added_evasion_rules: string[];
  removed_evasion_rules: string[];
}

export interface ThreatFeedsDiff {
  base_matches_count: number;
  target_matches_count: number;
  shared_matches: string[];
  target_novel_threat_matches: string[];
  base_only_matches: string[];
}

export interface RiskAssessmentDiff {
  base_score: number;
  target_score: number;
  score_delta: number;
  base_severity: string;
  target_severity: string;
  factor_deltas?: Record<string, number>;
}

export interface MITREAttackDiff {
  shared_techniques: string[];
  base_only: string[];
  target_only: string[];
}

export interface InvestigationComparison {
  schema_version: string;
  id: string;
  case_id: string;
  base_investigation_id: string;
  target_investigation_id: string;
  base_sample_sha256: string;
  target_sample_sha256: string;
  status: string;
  comparison_summary: ComparisonSummary;
  metadata_diff: MetadataDiff;
  permissions_diff: PermissionsDiff;
  components_diff: ComponentsDiff;
  dna_similarity: DNASimilarityDiff;
  code_evasion_diff: CodeEvasionDiff;
  threat_feeds_diff: ThreatFeedsDiff;
  risk_assessment_diff: RiskAssessmentDiff;
  mitre_attack_diff: MITREAttackDiff;
  created_at: string;
}

export interface InvestigationListItem {
  id: string;
  case_id: string;
  sample_id: string;
  latest_run_id?: string;
  status: string;
  coverage_status: string;
  created_at: string;
  updated_at: string;
  sample_sha256?: string;
  sample_size_bytes?: number;
  case_title?: string;
  package_name?: string;
  version_name?: string;
  label?: string;
  risk_score?: number | null;
  risk_severity?: string | null;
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

export async function apiPost<T, R>(path: string, token: string, body?: T, headers?: Record<string, string>): Promise<R> {
  const reqId = crypto.randomUUID();
  const response = await fetch(path, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      'X-Request-ID': reqId,
      'Idempotency-Key': reqId,
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!response.ok) {
    const resBody = await response.json().catch(() => ({}));
    throw new Error(resBody.message || `Request failed (${response.status})`);
  }
  const envelope = (await response.json()) as Envelope<R>;
  return envelope.data;
}
