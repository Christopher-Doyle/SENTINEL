import { ArrowRight } from 'lucide-react';
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import type { Severity } from '../api/types';
import { SEVERITIES } from '../api/types';
import { DetectionCard } from '../components/DetectionCard';
import { Drawer } from '../components/Overlay';
import {
  DemoTag,
  EmptyState,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  Score,
  SeverityBadge,
} from '../components/ui';
import { useApi, useNow } from '../hooks/useApi';
import { useLiveRefresh } from '../hooks/useLiveStream';
import { formatNumber, formatRelative } from '../lib/format';
import { EventDrawer } from './Events';

const PAGE = 25;

function DetectionDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { data, error, loading, reload } = useApi((signal) => api.detection(id, signal), [id]);
  const [eventId, setEventId] = useState<string | null>(null);
  return (
    <>
      <Drawer
        title="Detection"
        onClose={onClose}
        actions={
          data?.incident_id ? (
            <Link className="btn btn-sm" to={`/incidents/${data.incident_id}`}>
              Open incident <ArrowRight size={14} aria-hidden />
            </Link>
          ) : undefined
        }
      >
        <ErrorState error={error} onRetry={reload} />
        {loading && !data && <LoadingBlock rows={8} />}
        {data && <DetectionCard detection={data} onOpenEvent={setEventId} defaultOpen />}
      </Drawer>
      {eventId && <EventDrawer id={eventId} onClose={() => setEventId(null)} />}
    </>
  );
}

export default function DetectionsPage() {
  const [params, setParams] = useSearchParams();
  const now = useNow();
  const ruleId = params.get('rule') ?? undefined;
  const severity = (params.get('severity') as Severity | null) ?? undefined;
  const offset = Number(params.get('offset') ?? 0) || 0;
  const focus = params.get('focus');

  const rules = useApi((signal) => api.rules(signal), []);
  const list = useApi(
    (signal) => api.detections({ rule_id: ruleId, severity, limit: PAGE, offset }, signal),
    [ruleId, severity, offset],
  );
  useLiveRefresh(['detection.created', 'data.purged'], list.reload, 2000);

  const update = (changes: Record<string, string | null>) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [k, v] of Object.entries(changes)) {
          if (v) next.set(k, v);
          else next.delete(k);
        }
        return next;
      },
      { replace: true },
    );
  };

  const total = list.data?.total ?? 0;

  return (
    <div className="page">
      <PageHeader
        title="Detections"
        sub="Each detection records the rule version, the thresholds it used, what it observed and the evidence events."
        actions={
          <Link className="btn" to="/rules">
            Tune detection rules
          </Link>
        }
      />
      <Panel flush>
        <div className="filters">
          <div className="field">
            <label className="label" htmlFor="det-rule">
              Rule
            </label>
            <select
              id="det-rule"
              className="select"
              value={ruleId ?? ''}
              onChange={(e) => update({ rule: e.target.value || null, offset: null })}
            >
              <option value="">All rules</option>
              {(rules.data ?? []).map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} {r.name}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="label" htmlFor="det-sev">
              Severity
            </label>
            <select
              id="det-sev"
              className="select"
              value={severity ?? ''}
              onChange={(e) => update({ severity: e.target.value || null, offset: null })}
            >
              <option value="">All severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </option>
              ))}
            </select>
          </div>
        </div>
        <ErrorState error={list.error} onRetry={list.reload} />
        {list.loading && !list.data && <LoadingBlock rows={8} />}
        {list.data && list.data.items.length === 0 && (
          <EmptyState title={ruleId || severity ? 'No detections match these filters' : 'No detections yet'}>
            Detections appear when enabled rules match stored events. Run the demo replay from{' '}
            <Link to="/data">Data sources</Link> to see the rules fire.
          </EmptyState>
        )}
        {list.data && list.data.items.length > 0 && (
          <div className="table-wrap">
            <table className="data">
              <caption className="sr-only">Detections, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Detection</th>
                  <th scope="col">Severity</th>
                  <th scope="col" className="num">
                    Score
                  </th>
                  <th scope="col" className="hide-sm num">
                    Evidence
                  </th>
                  <th scope="col" className="hide-sm">
                    Entity
                  </th>
                  <th scope="col" className="hide-sm">
                    Detected
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((d) => (
                  <tr
                    key={d.id}
                    className="clickable"
                    aria-selected={focus === d.id}
                    onClick={() => update({ focus: d.id })}
                  >
                    <td>
                      <button
                        className="row-link"
                        style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer', textAlign: 'left' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          update({ focus: d.id });
                        }}
                      >
                        {d.title}
                      </button>
                      <span className="cell-sub">
                        <span className="mono">{d.rule_id}</span> {d.rule_name} <DemoTag show={d.is_demo} />
                      </span>
                    </td>
                    <td>
                      <SeverityBadge severity={d.severity} />
                    </td>
                    <td className="num">
                      <Score value={d.score} />
                    </td>
                    <td className="hide-sm num">{d.evidence_count}</td>
                    <td className="hide-sm">{d.actor ?? d.asset ?? '—'}</td>
                    <td className="hide-sm faint">{formatRelative(d.detected_at, now)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {total > 0 && (
          <div className="panel-foot">
            <span className="faint">
              {formatNumber(offset + 1)}–{formatNumber(Math.min(offset + PAGE, total))} of {formatNumber(total)}
            </span>
            <span className="spacer" />
            <button
              className="btn btn-sm"
              disabled={offset === 0}
              onClick={() => update({ offset: offset - PAGE > 0 ? String(offset - PAGE) : null })}
            >
              Previous
            </button>
            <button
              className="btn btn-sm"
              disabled={offset + PAGE >= total}
              onClick={() => update({ offset: String(offset + PAGE) })}
            >
              Next
            </button>
          </div>
        )}
      </Panel>
      {focus && <DetectionDrawer id={focus} onClose={() => update({ focus: null })} />}
    </div>
  );
}
