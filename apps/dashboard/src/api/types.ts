// Mirrors services/api/sentinel_api/schemas.py. Datetimes arrive as ISO-8601 strings.

export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type Status = 'open' | 'acknowledged' | 'investigating' | 'resolved' | 'reopened';
export type Resolution = 'true_positive' | 'false_positive' | 'benign' | 'duplicate';
export type Scenario = 'full-demo' | 'credential-attack' | 'process-burst' | 'baseline';
export type RangeKey = '1h' | '24h' | '7d';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
export const STATUSES: Status[] = ['open', 'acknowledged', 'investigating', 'resolved', 'reopened'];
export const RESOLUTIONS: Resolution[] = ['true_positive', 'false_positive', 'benign', 'duplicate'];
export const EVENT_KINDS = [
  'auth.success',
  'auth.failure',
  'process.start',
  'network.connection',
  'file.access',
  'system.info',
] as const;

export interface SessionInfo {
  authenticated: boolean;
  actor: string;
  expires_at: string;
  csrf_token?: string | null;
}

export interface FieldError {
  field: string;
  message: string;
}

export interface ReplayRun {
  replay_id: string;
  status: string;
  scenario: string;
  seed: number;
  speed: number;
  events_total: number;
  events_emitted: number;
  started_at: string;
  finished_at: string | null;
  error: string | null;
}

export interface ScenarioInfo {
  id: Scenario;
  title: string;
  description: string;
  duration_minutes: number;
}

export interface ReplayState {
  current: ReplayRun | null;
  recent: ReplayRun[];
  scenarios: ScenarioInfo[];
}

export interface ImportJob {
  id: string;
  source_id: string;
  origin: string;
  filename: string;
  file_format: string;
  size_bytes: number;
  sha256: string;
  status: string;
  rows_total: number;
  accepted: number;
  duplicates: number;
  rejected: number;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ImportReject {
  line_no: number;
  field: string;
  reason: string;
  excerpt: string;
}

export interface ImportJobDetail extends ImportJob {
  rejects: ImportReject[];
  rejects_truncated: boolean;
}

export interface LocalFile {
  filename: string;
  size_bytes: number;
  file_format: string;
}

export interface Source {
  id: string;
  kind: string;
  label: string;
  authorised: boolean;
  is_demo: boolean;
  created_at: string;
  event_count: number;
}

export interface EventRecord {
  id: string;
  source_id: string;
  source_label: string;
  is_demo: boolean;
  event_time: string;
  received_at: string;
  kind: string;
  actor: string | null;
  asset: string | null;
  ip: string | null;
  data: Record<string, unknown>;
  schema_version: string;
  fingerprint: string;
  raw_hash: string;
}

export interface EventDetail extends EventRecord {
  raw: Record<string, unknown>;
  detection_ids: string[];
}

export interface EventPage {
  items: EventRecord[];
  next_cursor: string | null;
}

export interface ScoreComponent {
  label: string;
  points: number;
  reason: string;
}

export interface ScoreBreakdown {
  total?: number;
  severity?: string;
  severity_reason?: string;
  components?: ScoreComponent[];
  disclaimer?: string;
}

export interface Explanation {
  observed?: Record<string, unknown>;
  thresholds?: Record<string, unknown>;
  summary?: string;
  trigger_event_id?: string;
  [key: string]: unknown;
}

export interface Detection {
  id: string;
  rule_id: string;
  rule_version: number;
  rule_name: string;
  severity: Severity;
  score: number;
  confidence: number;
  title: string;
  description: string;
  explanation: Explanation;
  score_breakdown: ScoreBreakdown;
  actor: string | null;
  asset: string | null;
  ip: string | null;
  window_start: string;
  window_end: string;
  detected_at: string;
  is_demo: boolean;
  evidence_count: number;
  incident_id: string | null;
}

export interface DetectionDetail extends Detection {
  evidence: EventRecord[];
}

export interface DetectionPage {
  items: Detection[];
  total: number;
}

export interface IncidentSummary {
  id: string;
  title: string;
  severity: Severity;
  status: Status;
  assignee: string | null;
  resolution: Resolution | null;
  risk_score: number;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
  version: number;
  is_demo: boolean;
  detection_count: number;
  event_count: number;
  rule_ids: string[];
  actors: string[];
  assets: string[];
}

export interface IncidentPage {
  items: IncidentSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface IncidentAction {
  id: string;
  actor: string;
  action: string;
  from_status: string | null;
  to_status: string | null;
  note: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface TimelineEntry {
  at: string;
  type: 'event' | 'detection' | 'action';
  title: string;
  detail: string | null;
  ref_id: string;
  severity: string | null;
  is_evidence: boolean;
}

export interface IncidentDetail extends IncidentSummary {
  score_breakdown: ScoreBreakdown;
  detections: DetectionDetail[];
  actions: IncidentAction[];
  timeline: TimelineEntry[];
  allowed_transitions: Status[];
  ips: string[];
}

export interface IncidentPatch {
  version: number;
  status?: Status;
  assignee?: string | null;
  note?: string;
  resolution?: Resolution;
}

export interface RuleParam {
  name: string;
  kind: string;
  default: number | boolean;
  minimum: number | null;
  maximum: number | null;
  unit: string;
  description: string;
}

export interface RuleRevision {
  version: number;
  enabled: boolean;
  severity: string;
  config: Record<string, number | boolean>;
  changed_by: string;
  note: string | null;
  created_at: string;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  version: number;
  enabled: boolean;
  severity: Severity;
  default_severity: Severity;
  config: Record<string, number | boolean>;
  params: RuleParam[];
  attack_reference: string;
  entity: string;
  updated_at: string;
  detection_count: number;
}

export interface RuleDetail extends Rule {
  revisions: RuleRevision[];
}

export interface DryRunDetection {
  title: string;
  rationale: string;
  severity: string;
  score: number;
  evidence_count: number;
  window_start: string;
  window_end: string;
}

export interface DryRunResult {
  rule_id: string;
  sample: string;
  events_evaluated: number;
  detections: DryRunDetection[];
  note: string;
}

export interface PurgeResult {
  scope: string;
  events_deleted: number;
  detections_deleted: number;
  incidents_deleted: number;
  sources_deleted: number;
}

export interface AuditEntry {
  id: string;
  created_at: string;
  actor: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  correlation_id: string | null;
}

export interface AuditPage {
  items: AuditEntry[];
  total: number;
}

export interface RuntimeInfo {
  worker_status: string;
  queue_depth_events: number;
  queue_capacity_events: number;
  pending_imports: number;
  batches_processed: number;
  events_accepted: number;
  events_duplicate: number;
  events_rejected: number;
  failures: number;
  worker_restarts: number;
  last_batch_at: string | null;
  last_error: string | null;
  replay_active: boolean;
  sse_clients: number;
}

export interface SeriesPoint {
  bucket_start: string;
  events: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface Overview {
  generated_at: string;
  range: RangeKey;
  bucket_seconds: number;
  totals: {
    events: number;
    events_demo: number;
    events_imported: number;
    events_in_range: number;
    events_received_last_hour: number;
    detections: number;
    active_incidents: number;
    critical_high_active: number;
    latest_event_time: string | null;
  };
  active_incidents_by_severity: Record<Severity, number>;
  incidents_by_status: Partial<Record<Status, number>>;
  detections_by_severity: Record<Severity, number>;
  detections_by_rule: { rule_id: string; rule_name: string; count: number }[];
  series: SeriesPoint[];
  recent_incidents: IncidentSummary[];
  recent_detections: {
    id: string;
    rule_id: string;
    title: string;
    severity: Severity;
    score: number;
    window_end: string;
    is_demo: boolean;
  }[];
  ingestion: RuntimeInfo & {
    rejected_rows_total: number;
    recent_imports: {
      id: string;
      filename: string;
      status: string;
      accepted: number;
      rejected: number;
      duplicates: number;
      created_at: string;
    }[];
  };
}

export interface SystemInfo {
  version: string;
  build_sha: string;
  app_env: string;
  bind: { host: string; port: number; loopback_only: boolean };
  demo_mode: boolean;
  retention_days: number;
  limits: Record<string, number>;
  auth: { mode: string; generated_token: boolean };
  runtime: RuntimeInfo;
  privacy: { outbound_telemetry: boolean; geolocation_lookups: boolean; export_masking_default: boolean };
}

export interface Readiness {
  status: 'ready' | 'degraded';
  version: string;
  build_sha: string;
  checks: { database: string; worker: string };
  queue_depth_events: number;
  uptime_seconds: number;
}

export interface StreamMessage {
  id: number;
  type: string;
  occurred_at: string;
  resource_id: string | null;
  payload: Record<string, unknown>;
}
