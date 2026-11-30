import { Search } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, type IncidentFilters } from '../api/client';
import type { Severity, Status } from '../api/types';
import { SEVERITIES, STATUSES } from '../api/types';
import {
  DemoTag,
  EmptyState,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Panel,
  Score,
  SeverityBadge,
  StatusBadge,
} from '../components/ui';
import { useApi, useDebounced, useNow } from '../hooks/useApi';
import { useLiveRefresh } from '../hooks/useLiveStream';
import { formatNumber, formatRelative, pluralise, STATUS_LABEL } from '../lib/format';

const PAGE = 25;
const ACTIVE: Status[] = ['open', 'acknowledged', 'investigating', 'reopened'];

export default function IncidentsPage() {
  const [params, setParams] = useSearchParams();
  const now = useNow();
  const [q, setQ] = useState(params.get('q') ?? '');
  const debouncedQ = useDebounced(q, 350);

  const statusParam = params.get('status') ?? 'active';
  const severities = params.getAll('severity').filter((s): s is Severity => SEVERITIES.includes(s as Severity));
  const sort = (params.get('sort') as IncidentFilters['sort']) ?? 'severity';
  const origin = (params.get('origin') as IncidentFilters['origin']) ?? undefined;
  const offset = Number(params.get('offset') ?? 0) || 0;

  const statuses: string[] | undefined =
    statusParam === 'active' ? ACTIVE : statusParam === 'all' ? undefined : [statusParam];

  const filters: IncidentFilters = {
    status: statuses,
    severity: severities.length ? severities : undefined,
    q: params.get('q') ?? undefined,
    sort,
    origin,
    limit: PAGE,
    offset,
  };
  const key = JSON.stringify(filters);
  const list = useApi((signal) => api.incidents(filters, signal), [key]);
  useLiveRefresh(['incident.created', 'incident.updated', 'data.purged'], list.reload, 2000);

  const update = (changes: Record<string, string | string[] | null>) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [k, v] of Object.entries(changes)) {
          next.delete(k);
          if (Array.isArray(v)) v.forEach((x) => next.append(k, x));
          else if (v) next.set(k, v);
        }
        if (!('offset' in changes)) next.delete('offset');
        return next;
      },
      { replace: true },
    );
  };

  useEffect(() => {
    if ((params.get('q') ?? '') !== debouncedQ) update({ q: debouncedQ || null });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debouncedQ]);

  const toggleSeverity = (s: Severity) => {
    const next = severities.includes(s) ? severities.filter((x) => x !== s) : [...severities, s];
    update({ severity: next });
  };

  const total = list.data?.total ?? 0;
  const filtered = statusParam !== 'active' || severities.length > 0 || !!params.get('q') || !!origin;

  return (
    <div className="page">
      <PageHeader
        title="Incidents"
        sub="Correlated detections grouped by shared actor or asset within a 30-minute window. Open one to investigate."
      />
      <Panel flush>
        <form className="filters" role="search" onSubmit={(e) => e.preventDefault()}>
          <div className="field grow">
            <label className="label" htmlFor="inc-q">
              Search
            </label>
            <div style={{ position: 'relative' }}>
              <Search
                size={15}
                aria-hidden
                style={{ position: 'absolute', left: 10, top: 10, color: 'var(--faint)' }}
              />
              <input
                id="inc-q"
                className="input"
                style={{ paddingLeft: 32 }}
                placeholder="Title, actor, asset or assignee"
                value={q}
                maxLength={128}
                onChange={(e) => setQ(e.target.value)}
              />
            </div>
          </div>
          <div className="field">
            <label className="label" htmlFor="inc-status">
              Status
            </label>
            <select
              id="inc-status"
              className="select"
              value={statusParam}
              onChange={(e) => update({ status: e.target.value === 'active' ? null : e.target.value })}
            >
              <option value="active">Active</option>
              <option value="all">All statuses</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {STATUS_LABEL[s]}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="label" htmlFor="inc-sort">
              Sort by
            </label>
            <select
              id="inc-sort"
              className="select"
              value={sort}
              onChange={(e) => update({ sort: e.target.value === 'severity' ? null : e.target.value })}
            >
              <option value="severity">Severity</option>
              <option value="risk">Risk score</option>
              <option value="recent">Most recent activity</option>
            </select>
          </div>
          <div className="field">
            <label className="label" htmlFor="inc-origin">
              Origin
            </label>
            <select
              id="inc-origin"
              className="select"
              value={origin ?? ''}
              onChange={(e) => update({ origin: e.target.value || null })}
            >
              <option value="">All origins</option>
              <option value="demo">Synthetic only</option>
              <option value="imported">Imported only</option>
            </select>
          </div>
          <fieldset className="field" style={{ border: 0, padding: 0, margin: 0, width: 'auto' }}>
            <legend className="label" style={{ marginBottom: 6 }}>
              Severity
            </legend>
            <div className="row" style={{ gap: 4 }}>
              {SEVERITIES.map((s) => (
                <button
                  type="button"
                  key={s}
                  className="btn btn-sm"
                  aria-pressed={severities.includes(s)}
                  onClick={() => toggleSeverity(s)}
                  style={
                    severities.includes(s)
                      ? { borderColor: `var(--sev-${s})`, color: `var(--sev-${s})`, background: `var(--sev-${s}-wash)` }
                      : undefined
                  }
                >
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </button>
              ))}
            </div>
          </fieldset>
        </form>
        <ErrorState error={list.error} onRetry={list.reload} />
        {list.loading && !list.data && <LoadingBlock rows={8} />}
        {list.data && list.data.items.length === 0 && (
          <EmptyState title={filtered ? 'No incidents match these filters' : 'No active incidents'}>
            {filtered ? (
              <button
                className="btn btn-sm"
                onClick={() => {
                  setQ('');
                  setParams(new URLSearchParams({ status: 'all' }), { replace: true });
                }}
              >
                Show all incidents
              </button>
            ) : (
              'Nothing needs triage right now. Incidents open automatically when detections fire.'
            )}
          </EmptyState>
        )}
        {list.data && list.data.items.length > 0 && (
          <div className="table-wrap">
            <table className="data">
              <caption className="sr-only">Incidents</caption>
              <thead>
                <tr>
                  <th scope="col">Incident</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">
                    Risk
                  </th>
                  <th scope="col" className="hide-md">
                    Entities
                  </th>
                  <th scope="col" className="hide-sm">
                    Assignee
                  </th>
                  <th scope="col" className="hide-sm">
                    Last activity
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((inc) => (
                  <tr key={inc.id}>
                    <td style={{ minWidth: 220 }}>
                      <Link className="row-link" to={`/incidents/${inc.id}`}>
                        {inc.title}
                      </Link>
                      <span className="cell-sub">
                        {pluralise(inc.detection_count, 'detection')}, {pluralise(inc.event_count, 'event')}{' '}
                        <span className="mono">{inc.rule_ids.join(' ')}</span> <DemoTag show={inc.is_demo} />
                      </span>
                    </td>
                    <td>
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td>
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="num">
                      <Score value={inc.risk_score} />
                    </td>
                    <td className="hide-md truncate" style={{ maxWidth: 200 }}>
                      {[...inc.actors, ...inc.assets].join(', ') || '—'}
                    </td>
                    <td className="hide-sm">{inc.assignee ?? <span className="faint">Unassigned</span>}</td>
                    <td className="hide-sm faint">{formatRelative(inc.last_seen, now)}</td>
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
    </div>
  );
}
