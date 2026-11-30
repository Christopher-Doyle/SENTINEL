import { useState } from 'react';
import { api } from '../api/client';
import { ErrorState, LoadingBlock, PageHeader, Panel } from '../components/ui';
import { useApi, useNow } from '../hooks/useApi';
import { useLiveStream } from '../hooks/useLiveStream';
import { displayValue, formatDateTime, formatNumber, formatRelative, humanise } from '../lib/format';

const AUDIT_PAGE = 25;

function Row({ label, value, tone }: { label: string; value: string; tone?: 'ok' | 'warn' | 'bad' }) {
  return (
    <div className="health-row">
      <span className="dot" data-tone={tone} />
      {label}
      <span className="val">{value}</span>
    </div>
  );
}

function AuditLog() {
  const [offset, setOffset] = useState(0);
  const [action, setAction] = useState('');
  const { data, error, loading, reload } = useApi(
    (signal) => api.audit({ limit: AUDIT_PAGE, offset, action: action || undefined }, signal),
    [offset, action],
  );
  const total = data?.total ?? 0;
  return (
    <Panel
      title="Audit log"
      hint="Append-only; database triggers block edits and deletes"
      flush
      actions={
        <div className="field" style={{ width: 220 }}>
          <label className="sr-only" htmlFor="audit-action">
            Filter by action
          </label>
          <select
            id="audit-action"
            className="select"
            value={action}
            onChange={(e) => {
              setAction(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All actions</option>
            {[
              'session.login',
              'session.login_failed',
              'session.logout',
              'incident.updated',
              'rule.updated',
              'report.exported',
              'import.queued',
              'import.completed',
              'replay.started',
              'data.purged',
              'retention.purged',
            ].map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        </div>
      }
    >
      <ErrorState error={error} onRetry={reload} />
      {loading && !data && <LoadingBlock rows={6} />}
      {data && data.items.length === 0 && <p className="muted" style={{ padding: 16 }}>No audit entries match.</p>}
      {data && data.items.length > 0 && (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th scope="col">Time (UTC)</th>
                <th scope="col">Action</th>
                <th scope="col">Actor</th>
                <th scope="col" className="hide-sm">
                  Target
                </th>
                <th scope="col" className="hide-sm">
                  Details
                </th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((a) => (
                <tr key={a.id}>
                  <td className="num faint" style={{ whiteSpace: 'nowrap' }}>
                    {formatDateTime(a.created_at).replace(' UTC', '')}
                  </td>
                  <td className="mono">{a.action}</td>
                  <td>{a.actor}</td>
                  <td className="hide-sm mono faint">
                    {a.target_type ? `${a.target_type}:${(a.target_id ?? '').slice(0, 12)}` : '—'}
                  </td>
                  <td className="hide-sm faint truncate mono" style={{ maxWidth: 320, fontSize: '0.74rem' }}>
                    {Object.keys(a.details).length ? JSON.stringify(a.details) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {total > 0 && (
        <div className="panel-foot">
          <span className="faint">
            {formatNumber(offset + 1)}–{formatNumber(Math.min(offset + AUDIT_PAGE, total))} of {formatNumber(total)}
          </span>
          <span className="spacer" />
          <button
            className="btn btn-sm"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - AUDIT_PAGE))}
          >
            Newer
          </button>
          <button
            className="btn btn-sm"
            disabled={offset + AUDIT_PAGE >= total}
            onClick={() => setOffset(offset + AUDIT_PAGE)}
          >
            Older
          </button>
        </div>
      )}
    </Panel>
  );
}

export default function SystemPage() {
  const now = useNow(10_000);
  const live = useLiveStream();
  const ready = useApi((signal) => api.ready(signal), [Math.floor(now / 10_000)]);
  const sys = useApi((signal) => api.system(signal), [Math.floor(now / 10_000)]);

  const r = ready.data;
  const s = sys.data;
  const rt = s?.runtime;
  const LIMIT_UNITS: Record<string, string> = { max_upload_mb: 'MB', max_line_bytes: 'bytes' };
  const LIMIT_LABEL: Record<string, string> = {
    max_upload_mb: 'Max upload size',
    max_rows_per_import: 'Max rows per import',
    max_line_bytes: 'Max line length',
    batch_size: 'Batch size',
    max_queue_events: 'Max queued events',
    max_pending_imports: 'Max pending imports',
    max_stored_events: 'Max stored events',
    max_sse_clients: 'Max live clients',
  };

  return (
    <div className="page">
      <PageHeader title="System health" sub="Readiness, runtime counters, effective limits and the audit trail. Refreshes every 10 seconds." />
      <ErrorState error={sys.error} onRetry={sys.reload} />
      {!s && sys.loading && <LoadingBlock rows={6} />}
      {s && rt && (
        <div className="grid grid-3" style={{ alignItems: 'start' }}>
          <Panel title="Readiness">
            <Row
              label="Overall"
              value={r ? r.status : 'checking'}
              tone={r ? (r.status === 'ready' ? 'ok' : 'bad') : undefined}
            />
            <Row
              label="Database"
              value={r?.checks.database ?? '—'}
              tone={r ? (r.checks.database === 'ok' ? 'ok' : 'bad') : undefined}
            />
            <Row
              label="Pipeline worker"
              value={rt.worker_status}
              tone={rt.worker_status === 'running' ? 'ok' : 'warn'}
            />
            <Row label="Live stream" value={live.state} tone={live.state === 'live' ? 'ok' : 'warn'} />
            <Row label="Uptime" value={r ? `${Math.floor(r.uptime_seconds / 60)} min` : '—'} />
            <Row label="Version" value={`${s.version} (${s.build_sha})`} />
            <Row label="Environment" value={s.app_env} />
          </Panel>
          <Panel title="Pipeline counters" hint="Since process start">
            <Row label="Batches processed" value={formatNumber(rt.batches_processed)} />
            <Row label="Events accepted" value={formatNumber(rt.events_accepted)} />
            <Row label="Duplicates skipped" value={formatNumber(rt.events_duplicate)} />
            <Row
              label="Rows rejected"
              value={formatNumber(rt.events_rejected)}
              tone={rt.events_rejected ? 'warn' : 'ok'}
            />
            <Row label="Batch failures" value={formatNumber(rt.failures)} tone={rt.failures ? 'warn' : 'ok'} />
            <Row label="Worker restarts" value={formatNumber(rt.worker_restarts)} tone={rt.worker_restarts ? 'warn' : 'ok'} />
            <Row
              label="Queue"
              value={`${formatNumber(rt.queue_depth_events)} / ${formatNumber(rt.queue_capacity_events)}`}
            />
            <Row label="Pending imports" value={formatNumber(rt.pending_imports)} />
            <Row label="Live clients" value={formatNumber(rt.sse_clients)} />
            <Row label="Last batch" value={formatRelative(rt.last_batch_at, now)} />
            {rt.last_error && (
              <p className="help" style={{ marginTop: 8 }}>
                Last error: {rt.last_error}
              </p>
            )}
          </Panel>
          <Panel title="Security and privacy">
            <Row
              label="Network binding"
              value={`${s.bind.host}:${s.bind.port}`}
              tone={s.bind.loopback_only ? 'ok' : 'warn'}
            />
            <Row label="Authentication" value="Owner token + session" tone="ok" />
            <Row label="Outbound telemetry" value={s.privacy.outbound_telemetry ? 'on' : 'none'} tone="ok" />
            <Row label="Geolocation lookups" value={s.privacy.geolocation_lookups ? 'on' : 'none'} tone="ok" />
            <Row label="Report masking default" value={s.privacy.export_masking_default ? 'on' : 'off'} tone="ok" />
            <Row label="Data retention" value={`${s.retention_days} days`} />
            {s.auth.generated_token && (
              <p className="help" style={{ marginTop: 8 }}>
                The access token was generated at start-up. Set SENTINEL_ACCESS_TOKEN to keep it stable across restarts.
              </p>
            )}
          </Panel>
        </div>
      )}
      {s && (
        <Panel title="Effective limits" hint="Configured through environment variables">
          <dl className="kv" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(150px, max-content) minmax(80px, 1fr))' }}>
            {Object.entries(s.limits).map(([k, v]) => (
              <div key={k} style={{ display: 'contents' }}>
                <dt>{LIMIT_LABEL[k] ?? humanise(k)}</dt>
                <dd className="num">
                  {displayValue(v)} {LIMIT_UNITS[k] ?? ''}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>
      )}
      <AuditLog />
    </div>
  );
}
