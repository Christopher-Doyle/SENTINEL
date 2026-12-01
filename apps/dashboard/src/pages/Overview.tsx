import { Database, PlayCircle, Radar } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import type { Overview, RangeKey, Severity } from '../api/types';
import { SEVERITIES } from '../api/types';
import { RuleBars, SignalTrace } from '../components/charts';
import { useToast } from '../components/Toast';
import {
  DemoTag,
  EmptyState,
  ErrorState,
  LoadingBlock,
  MetaLine,
  PageHeader,
  Panel,
  Score,
  SeverityBadge,
  Skeleton,
  StatusBadge,
} from '../components/ui';
import { useApi, useNow } from '../hooks/useApi';
import { useLiveRefresh } from '../hooks/useLiveStream';
import { formatNumber, formatRelative, pluralise } from '../lib/format';

const RANGES: { key: RangeKey; label: string }[] = [
  { key: '1h', label: '1 hour' },
  { key: '24h', label: '24 hours' },
  { key: '7d', label: '7 days' },
];

function KpiBand({ data }: { data: Overview }) {
  const t = data.totals;
  const ing = data.ingestion;
  const workerOk = ing.worker_status === 'running';
  const byStatus = data.incidents_by_status;
  const triaging = (byStatus.acknowledged ?? 0) + (byStatus.investigating ?? 0);
  return (
    <section className="kpi-band" aria-label="Key figures">
      <Link className="kpi" to="/events">
        <span className="kpi-label">Events stored</span>
        <span className="kpi-value">{formatNumber(t.events)}</span>
        <span className="kpi-meta">
          {formatNumber(t.events_received_last_hour)} received in the last hour
        </span>
      </Link>
      <Link className="kpi" to="/incidents">
        <span className="kpi-label">Active incidents</span>
        <span className="kpi-value">{formatNumber(t.active_incidents)}</span>
        <span className="kpi-meta">{triaging} in triage</span>
      </Link>
      <Link className="kpi" to="/incidents?severity=critical&severity=high">
        <span className="kpi-label">Critical and high</span>
        <span className="kpi-value" data-tone={t.critical_high_active > 0 ? 'critical' : undefined}>
          {formatNumber(t.critical_high_active)}
        </span>
        <span className="kpi-meta">active incidents needing attention</span>
      </Link>
      <Link className="kpi" to="/detections">
        <span className="kpi-label">Detections</span>
        <span className="kpi-value">{formatNumber(t.detections)}</span>
        <span className="kpi-meta">from {pluralise(data.detections_by_rule.length, 'rule')}</span>
      </Link>
      <Link className="kpi" to="/system">
        <span className="kpi-label">Ingestion</span>
        <span className="kpi-value" data-tone={workerOk ? 'ok' : 'warn'} style={{ fontSize: '1.4rem', paddingTop: 6 }}>
          {workerOk ? 'Healthy' : ing.worker_status}
        </span>
        <span className="kpi-meta">
          Queue {formatNumber(ing.queue_depth_events)} / {formatNumber(ing.queue_capacity_events)}
        </span>
      </Link>
    </section>
  );
}

function SeverityDistribution({ counts, label }: { counts: Record<Severity, number>; label: string }) {
  const total = SEVERITIES.reduce((n, s) => n + counts[s], 0);
  return (
    <div className="stack-s">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <span className="section-title" style={{ margin: 0 }}>
          {label}
        </span>
        <span className="faint num">{formatNumber(total)}</span>
      </div>
      <div
        className="sev-bar"
        role="img"
        aria-label={`${label}: ${SEVERITIES.map((s) => `${counts[s]} ${s}`).join(', ')}`}
      >
        {total > 0 &&
          SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
            <span key={s} data-sev={s} style={{ width: `${(counts[s] / total) * 100}%` }} />
          ))}
      </div>
      <ul className="sev-list">
        {SEVERITIES.map((s) => (
          <li key={s}>
            <SeverityBadge severity={s} />
            <span className="count">{counts[s]}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Onboarding({ onStarted }: { onStarted: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const start = async () => {
    setBusy(true);
    try {
      await api.startReplay('full-demo', 42, 4);
      toast.success('Demo replay started. Synthetic events will appear as they are generated.');
      onStarted();
    } catch (err) {
      toast.apiError(err, 'Could not start the replay.');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel>
      <EmptyState
        icon={<Radar size={32} aria-hidden />}
        title="No telemetry yet"
        action={
          <div className="row" style={{ justifyContent: 'center' }}>
            <button className="btn btn-primary" onClick={start} disabled={busy}>
              <PlayCircle size={16} aria-hidden />
              {busy ? 'Starting…' : 'Run demo replay'}
            </button>
            <Link className="btn" to="/data">
              <Database size={16} aria-hidden />
              Import a file
            </Link>
          </div>
        }
      >
        Run the seeded demo to generate a synthetic credential attack, impossible-travel sign-in and process burst,
        or import a JSONL or CSV file you are authorised to analyse. Demo data is always labelled synthetic.
      </EmptyState>
    </Panel>
  );
}

export function OverviewPage() {
  const [range, setRange] = useState<RangeKey>('1h');
  const now = useNow();
  const { data, error, loading, reload } = useApi((signal) => api.overview(range, signal), [range]);
  useLiveRefresh(
    ['ingest.batch', 'detection.created', 'incident.created', 'incident.updated', 'data.purged', 'import.status'],
    reload,
    2000,
  );

  const rangeLabel = RANGES.find((r) => r.key === range)?.label ?? range;

  return (
    <div className="page">
      <PageHeader
        title="Overview"
        sub="Every figure is computed from stored events at request time. Times are UTC."
        actions={
          <div className="segmented" role="group" aria-label="Time range">
            {RANGES.map((r) => (
              <button key={r.key} aria-pressed={range === r.key} onClick={() => setRange(r.key)}>
                {r.label}
              </button>
            ))}
          </div>
        }
      />
      <ErrorState error={error} onRetry={reload} />
      {!data && loading && (
        <>
          <Skeleton height={104} />
          <Skeleton height={330} />
        </>
      )}
      {data && data.totals.events === 0 && <Onboarding onStarted={reload} />}
      {data && (
        <>
          <KpiBand data={data} />
          <section className="panel" aria-labelledby="trace-title">
            <div className="trace-head">
              <div className="trace-title">
                <h2 id="trace-title">Signal trace</h2>
                <p>
                  Event volume with detections stacked by severity, last {rangeLabel} in{' '}
                  {data.bucket_seconds >= 3600
                    ? `${data.bucket_seconds / 3600}-hour`
                    : `${data.bucket_seconds / 60}-minute`}{' '}
                  intervals.
                </p>
              </div>
              <MetaLine className="faint trace-meta">
                <span>{formatNumber(data.totals.events_in_range)} events in range</span>
                {data.totals.latest_event_time && (
                  <span>Latest {formatRelative(data.totals.latest_event_time, now)}</span>
                )}
              </MetaLine>
            </div>
            <div className="trace-body">
              <SignalTrace series={data.series} bucketSeconds={data.bucket_seconds} />
            </div>
          </section>

          <div className="grid grid-main-side">
            <Panel
              title="Recent incidents"
              flush
              actions={
                <Link className="btn btn-ghost btn-sm" to="/incidents">
                  View all incidents
                </Link>
              }
            >
              {data.recent_incidents.length === 0 ? (
                <EmptyState title="No incidents">
                  Incidents open automatically when detections fire. None have been raised yet.
                </EmptyState>
              ) : (
                <div className="table-wrap">
                  <table className="data">
                    <thead>
                      <tr>
                        <th scope="col">Incident</th>
                        <th scope="col">Severity</th>
                        <th scope="col" className="hide-sm">
                          Status
                        </th>
                        <th scope="col" className="num">
                          Risk
                        </th>
                        <th scope="col" className="hide-sm">
                          Last activity
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_incidents.map((inc) => (
                        <tr key={inc.id}>
                          <td>
                            <Link className="row-link" to={`/incidents/${inc.id}`}>
                              {inc.title}
                            </Link>
                            <MetaLine className="cell-sub">
                              <span>{pluralise(inc.detection_count, 'detection')}</span>
                              <span>{pluralise(inc.event_count, 'event')}</span>
                              {inc.is_demo && <DemoTag />}
                            </MetaLine>
                          </td>
                          <td>
                            <SeverityBadge severity={inc.severity} />
                          </td>
                          <td className="hide-sm">
                            <StatusBadge status={inc.status} />
                          </td>
                          <td className="num">
                            <Score value={inc.risk_score} />
                          </td>
                          <td className="hide-sm faint">{formatRelative(inc.last_seen, now)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
            <Panel title="Severity distribution">
              <div className="stack">
                <SeverityDistribution counts={data.active_incidents_by_severity} label="Active incidents" />
                <SeverityDistribution counts={data.detections_by_severity} label="All detections" />
              </div>
            </Panel>
          </div>

          <div className="grid grid-2">
            <Panel
              title="Latest detections"
              flush
              actions={
                <Link className="btn btn-ghost btn-sm" to="/detections">
                  View all detections
                </Link>
              }
            >
              {data.recent_detections.length === 0 ? (
                <EmptyState title="No detections">Rules have not matched any stored events.</EmptyState>
              ) : (
                <ul className="list">
                  {data.recent_detections.map((d) => (
                    <li key={d.id}>
                      <Link className="list-item-link" to={`/detections?focus=${d.id}`}>
                        <SeverityBadge severity={d.severity} />
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div className="list-title truncate">{d.title}</div>
                          <MetaLine className="list-meta">
                            <span className="mono">{d.rule_id}</span>
                            <span>Score {d.score}</span>
                            <span>{formatRelative(d.window_end, now)}</span>
                          </MetaLine>
                        </div>
                        {d.is_demo && <DemoTag />}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel
              title="Ingestion and pipeline"
              actions={
                <Link className="btn btn-ghost btn-sm" to="/data">
                  Manage data sources
                </Link>
              }
            >
              <IngestionHealth data={data} now={now} />
            </Panel>
          </div>

          {data.detections_by_rule.length > 0 && (
            <Panel title="Detections by rule" hint="All stored detections" flush>
              <RuleBars data={data.detections_by_rule} />
            </Panel>
          )}
        </>
      )}
      {data && loading && <span className="sr-only">Refreshing</span>}
      {!data && !loading && !error && <LoadingBlock />}
    </div>
  );
}

function IngestionHealth({ data, now }: { data: Overview; now: number }) {
  const ing = data.ingestion;
  const tone = (ok: boolean, warn = false) => (ok ? 'ok' : warn ? 'warn' : 'bad');
  const queuePct = ing.queue_capacity_events ? ing.queue_depth_events / ing.queue_capacity_events : 0;
  return (
    <div className="stack">
      <div>
        <div className="health-row">
          <span className="dot" data-tone={tone(ing.worker_status === 'running', ing.worker_status === 'starting')} />
          Pipeline worker
          <span className="val">{ing.worker_status}</span>
        </div>
        <div className="health-row">
          <span className="dot" data-tone={tone(queuePct < 0.5, queuePct < 0.9)} />
          Queue depth
          <span className="val">
            {formatNumber(ing.queue_depth_events)} of {formatNumber(ing.queue_capacity_events)}
          </span>
        </div>
        <div className="health-row">
          <span className="dot" data-tone={tone(ing.failures === 0, true)} />
          Batch failures since start
          <span className="val">{formatNumber(ing.failures)}</span>
        </div>
        <div className="health-row">
          <span className="dot" data-tone={ing.replay_active ? 'ok' : undefined} />
          Demo replay
          <span className="val">{ing.replay_active ? 'running' : 'idle'}</span>
        </div>
        <div className="health-row">
          <span className="dot" />
          Last batch processed
          <span className="val">{formatRelative(ing.last_batch_at, now)}</span>
        </div>
        <div className="health-row">
          <span className="dot" data-tone={ing.rejected_rows_total === 0 ? 'ok' : 'warn'} />
          Rows rejected by validation
          <span className="val">{formatNumber(ing.rejected_rows_total)}</span>
        </div>
      </div>
      {ing.recent_imports.length > 0 && (
        <div>
          <div className="section-title">Recent imports</div>
          <ul className="sev-list">
            {ing.recent_imports.map((imp) => (
              <li key={imp.id}>
                <span className="truncate mono" style={{ maxWidth: '55%' }} title={imp.filename}>
                  {imp.filename}
                </span>
                <span className="faint">{imp.status}</span>
                <MetaLine className="count">
                  <span>{formatNumber(imp.accepted)} accepted</span>
                  <span>{formatNumber(imp.rejected)} rejected</span>
                </MetaLine>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
