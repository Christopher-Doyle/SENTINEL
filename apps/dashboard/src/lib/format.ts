import type { Resolution, Status } from '../api/types';

const nf = new Intl.NumberFormat('en-GB');
const dtf = new Intl.DateTimeFormat('en-GB', {
  day: '2-digit',
  month: 'short',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});
const timeOnly = new Intl.DateTimeFormat('en-GB', {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});
const shortTick = new Intl.DateTimeFormat('en-GB', {
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});
const dayTick = new Intl.DateTimeFormat('en-GB', {
  day: '2-digit',
  month: 'short',
  hour: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});

export const formatNumber = (n: number | null | undefined): string => (n == null ? '—' : nf.format(n));

/** All timestamps are shown in UTC so evidence lines up with exported reports. */
export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : `${dtf.format(d)} UTC`;
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : timeOnly.format(d);
}

export function formatTick(iso: string, bucketSeconds: number): string {
  const d = new Date(iso);
  return bucketSeconds >= 6 * 3600 ? dayTick.format(d) : shortTick.format(d);
}

export function formatRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return '—';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '—';
  // The caller's clock may lag a few seconds behind fresh server timestamps.
  let diff = Math.round((now - then) / 1000);
  if (diff < 0 && diff > -300) diff = 0;
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? 'ago' : 'from now';
  if (abs < 45) return diff >= 0 ? 'just now' : 'in a moment';
  if (abs < 3600) return `${Math.round(abs / 60)} min ${suffix}`;
  if (abs < 86400) return `${Math.round(abs / 3600)} h ${suffix}`;
  return `${Math.round(abs / 86400)} d ${suffix}`;
}

export function formatDuration(fromIso: string, toIso: string): string {
  const secs = Math.max(0, Math.round((new Date(toIso).getTime() - new Date(fromIso).getTime()) / 1000));
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ${secs % 60}s`;
  return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const STATUS_LABEL: Record<Status, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  investigating: 'Investigating',
  resolved: 'Resolved',
  reopened: 'Reopened',
};

/** The verb shown on the button that moves an incident into a status. */
export const TRANSITION_VERB: Record<Status, string> = {
  open: 'Open',
  acknowledged: 'Acknowledge',
  investigating: 'Start investigating',
  resolved: 'Resolve',
  reopened: 'Reopen',
};

export const RESOLUTION_LABEL: Record<Resolution, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign / expected',
  duplicate: 'Duplicate',
};

export const KIND_LABEL: Record<string, string> = {
  'auth.success': 'Sign-in succeeded',
  'auth.failure': 'Sign-in failed',
  'process.start': 'Process started',
  'network.connection': 'Network connection',
  'file.access': 'File access',
  'system.info': 'System info',
};

export function humanise(key: string): string {
  const s = key.replace(/_/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Render an arbitrary JSON value as display text (never as HTML). */
export function displayValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'number') return Number.isInteger(value) ? nf.format(value) : String(value);
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  if (typeof value === 'string') return value;
  return JSON.stringify(value);
}

export function pluralise(n: number, one: string, many = `${one}s`): string {
  return `${formatNumber(n)} ${n === 1 ? one : many}`;
}
