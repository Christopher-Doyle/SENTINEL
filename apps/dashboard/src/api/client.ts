import type {
  AuditPage,
  DetectionDetail,
  DetectionPage,
  DryRunResult,
  EventDetail,
  EventPage,
  FieldError,
  ImportJob,
  ImportJobDetail,
  IncidentDetail,
  IncidentPage,
  IncidentPatch,
  LocalFile,
  Overview,
  PurgeResult,
  RangeKey,
  Readiness,
  ReplayState,
  RuleDetail,
  Rule,
  Scenario,
  SessionInfo,
  Severity,
  Source,
  SystemInfo,
} from './types';

const CSRF_COOKIE = 'sentinel_csrf';
const CSRF_HEADER = 'X-CSRF-Token';
export const UNAUTHORIZED_EVENT = 'sentinel:unauthorized';

/** Error raised for any non-2xx API response. Messages come from the server's error envelope. */
export class ApiError extends Error {
  readonly status: number;
  readonly fields: FieldError[];
  readonly correlationId: string | null;

  constructor(status: number, message: string, fields: FieldError[] = [], correlationId: string | null = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.fields = fields;
    this.correlationId = correlationId;
  }
}

let csrfFallback: string | null = null;

export function setCsrfToken(token: string | null | undefined): void {
  csrfFallback = token ?? null;
}

export function readCsrfToken(): string | null {
  const match = document.cookie.split('; ').find((c) => c.startsWith(`${CSRF_COOKIE}=`));
  if (match) return decodeURIComponent(match.slice(CSRF_COOKIE.length + 1));
  return csrfFallback;
}

type Query = Record<string, string | number | boolean | null | undefined | (string | number)[]>;

export function buildQuery(params: Query = {}): string {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) value.forEach((v) => qs.append(key, String(v)));
    else qs.append(key, String(value));
  }
  const s = qs.toString();
  return s ? `?${s}` : '';
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  form?: FormData;
  signal?: AbortSignal;
  raw?: boolean;
}

async function parseError(res: Response): Promise<ApiError> {
  let message = `Request failed (${res.status}).`;
  let fields: FieldError[] = [];
  let correlationId: string | null = res.headers.get('x-correlation-id');
  try {
    const body: unknown = await res.json();
    const err = (body as { error?: { message?: unknown; fields?: unknown; correlation_id?: unknown } }).error;
    if (err) {
      if (typeof err.message === 'string') message = err.message;
      if (Array.isArray(err.fields)) fields = err.fields as FieldError[];
      if (typeof err.correlation_id === 'string') correlationId = err.correlation_id;
    }
  } catch {
    // Non-JSON error body (e.g. proxy failure): keep the generic message.
  }
  if (res.status === 429) {
    const retry = res.headers.get('retry-after');
    if (retry) message = `${message} Retry in ${retry}s.`;
  }
  return new ApiError(res.status, message, fields, correlationId);
}

export async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  let body: BodyInit | undefined;
  if (opts.form) {
    body = opts.form;
  } else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  if (method !== 'GET') {
    const token = readCsrfToken();
    if (token) headers[CSRF_HEADER] = token;
  }
  let res: Response;
  try {
    res = await fetch(path, { method, headers, body, credentials: 'same-origin', signal: opts.signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new ApiError(0, 'Cannot reach the SENTINEL API. Check that the server is running.');
  }
  if (!res.ok) {
    const error = await parseError(res);
    if (res.status === 401 && path !== '/api/v1/session') {
      window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
    }
    throw error;
  }
  if (opts.raw) return (await res.text()) as T;
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export interface EventFilters {
  kind?: string;
  actor?: string;
  asset?: string;
  ip?: string;
  origin?: 'demo' | 'imported';
  source_id?: string;
  q?: string;
  since?: string;
  until?: string;
  cursor?: string;
  limit?: number;
}

export interface IncidentFilters {
  status?: string[];
  severity?: string[];
  q?: string;
  origin?: 'demo' | 'imported';
  assignee?: string;
  sort?: 'severity' | 'recent' | 'risk';
  limit?: number;
  offset?: number;
}

export const api = {
  session: () => request<SessionInfo>('/api/v1/session'),
  login: (token: string) => request<SessionInfo>('/api/v1/session', { method: 'POST', body: { token } }),
  logout: () => request<void>('/api/v1/session', { method: 'DELETE' }),

  overview: (range: RangeKey, signal?: AbortSignal) =>
    request<Overview>(`/api/v1/stats/overview${buildQuery({ range })}`, { signal }),
  system: (signal?: AbortSignal) => request<SystemInfo>('/api/v1/system', { signal }),
  ready: async (signal?: AbortSignal): Promise<Readiness> => {
    const res = await fetch('/health/ready', { credentials: 'same-origin', signal });
    return (await res.json()) as Readiness;
  },
  audit: (params: { limit?: number; offset?: number; action?: string }, signal?: AbortSignal) =>
    request<AuditPage>(`/api/v1/audit${buildQuery(params)}`, { signal }),

  events: (filters: EventFilters, signal?: AbortSignal) =>
    request<EventPage>(`/api/v1/events${buildQuery({ ...filters })}`, { signal }),
  event: (id: string, signal?: AbortSignal) =>
    request<EventDetail>(`/api/v1/events/${encodeURIComponent(id)}`, { signal }),

  detections: (
    params: { rule_id?: string; severity?: Severity; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => request<DetectionPage>(`/api/v1/detections${buildQuery(params)}`, { signal }),
  detection: (id: string, signal?: AbortSignal) =>
    request<DetectionDetail>(`/api/v1/detections/${encodeURIComponent(id)}`, { signal }),

  incidents: (filters: IncidentFilters, signal?: AbortSignal) =>
    request<IncidentPage>(`/api/v1/incidents${buildQuery({ ...filters })}`, { signal }),
  incident: (id: string, signal?: AbortSignal) =>
    request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`, { signal }),
  patchIncident: (id: string, patch: IncidentPatch) =>
    request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`, { method: 'PATCH', body: patch }),
  report: (id: string, format: 'md' | 'json', mask: boolean) =>
    request<string>(`/api/v1/incidents/${encodeURIComponent(id)}/report${buildQuery({ format, mask })}`, {
      raw: true,
    }),

  rules: (signal?: AbortSignal) => request<Rule[]>('/api/v1/rules', { signal }),
  rule: (id: string, signal?: AbortSignal) =>
    request<RuleDetail>(`/api/v1/rules/${encodeURIComponent(id)}`, { signal }),
  updateRule: (
    id: string,
    body: {
      version: number;
      enabled?: boolean;
      severity?: Severity;
      config?: Record<string, number | boolean>;
      note?: string;
    },
  ) => request<RuleDetail>(`/api/v1/rules/${encodeURIComponent(id)}`, { method: 'PUT', body }),
  dryRun: (id: string, body: { config?: Record<string, number | boolean>; severity?: Severity }) =>
    request<DryRunResult>(`/api/v1/rules/${encodeURIComponent(id)}/dry-run`, {
      method: 'POST',
      body: { ...body, sample: 'scenario', scenario: 'full-demo', seed: 42 },
    }),

  replay: (signal?: AbortSignal) => request<ReplayState>('/api/v1/replay', { signal }),
  startReplay: (scenario: Scenario, seed: number, speed: number) =>
    request<{ replay_id: string; status: string }>('/api/v1/replay/start', {
      method: 'POST',
      body: { scenario, seed, speed },
    }),
  replayControl: (action: 'stop' | 'pause' | 'resume') =>
    request<{ status: string }>(`/api/v1/replay/${action}`, { method: 'POST' }),

  sources: (signal?: AbortSignal) => request<Source[]>('/api/v1/sources', { signal }),
  imports: (signal?: AbortSignal) => request<ImportJob[]>('/api/v1/sources/imports', { signal }),
  importDetail: (id: string, signal?: AbortSignal) =>
    request<ImportJobDetail>(`/api/v1/sources/imports/${encodeURIComponent(id)}`, { signal }),
  localFiles: (signal?: AbortSignal) => request<LocalFile[]>('/api/v1/sources/local-files', { signal }),
  importLocal: (filename: string) =>
    request<{ import_job_id: string; status: string }>('/api/v1/sources/import-local', {
      method: 'POST',
      body: { filename, consent: true },
    }),
  uploadImport: (file: File) => {
    const form = new FormData();
    form.append('file', file);
    form.append('consent', 'true');
    return request<{ import_job_id: string; status: string }>('/api/v1/sources/import', {
      method: 'POST',
      form,
    });
  },
  purge: (scope: 'demo' | 'imported' | 'all', confirm: string) =>
    request<PurgeResult>('/api/v1/data/purge', { method: 'POST', body: { scope, confirm } }),
};
