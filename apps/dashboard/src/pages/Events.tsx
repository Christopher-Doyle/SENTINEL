import { Pause, Play, Search } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, type EventFilters } from '../api/client';
import type { EventRecord } from '../api/types';
import { EVENT_KINDS } from '../api/types';
import { Drawer } from '../components/Overlay';
import { DemoTag, EmptyState, ErrorState, LoadingBlock, PageHeader, Panel, SwapIcon } from '../components/ui';
import { useApi, useDebounced } from '../hooks/useApi';
import { useLiveStream } from '../hooks/useLiveStream';
import { formatDateTime, KIND_LABEL, pluralise } from '../lib/format';

const PAGE = 50;

/** A short, human-readable digest of the event payload for the table (full data is in the drawer). */
export function summarise(ev: EventRecord): string {
  const d = ev.data;
  const obj = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
  const str = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');
  const proc = obj(d.process);
  if (proc) {
    const name = str(proc.name);
    const parent = str(proc.parent);
    return parent ? `${name} (parent ${parent})` : name;
  }
  const geo = obj(d.geo);
  const parts: string[] = [];
  if (str(d.service)) parts.push(str(d.service));
  if (str(d.reason)) parts.push(str(d.reason).replace(/_/g, ' '));
  if (str(d.method)) parts.push(str(d.method));
  if (geo && str(geo.label)) parts.push(str(geo.label));
  if (str(d.destination)) parts.push(`${str(d.destination)}${str(d.port) ? `:${str(d.port)}` : ''}`);
  if (str(d.message)) parts.push(str(d.message));
  return parts.slice(0, 3).join(', ');
}

export function EventDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { data, error, loading, reload } = useApi((signal) => api.event(id, signal), [id]);
  const [view, setView] = useState<'normalised' | 'raw'>('normalised');
  return (
    <Drawer title="Event" onClose={onClose}>
      <ErrorState error={error} onRetry={reload} />
      {loading && !data && <LoadingBlock rows={8} />}
      {data && (
        <>
          <div className="row">
            <span className="tag mono">{data.kind}</span>
            <DemoTag show={data.is_demo} />
            <span className="faint" style={{ fontSize: 'var(--fs-xs)' }}>
              schema v{data.schema_version}
            </span>
          </div>
          <dl className="kv">
            <dt>Event time</dt>
            <dd className="num">{formatDateTime(data.event_time)}</dd>
            <dt>Received</dt>
            <dd className="num">{formatDateTime(data.received_at)}</dd>
            <dt>Actor</dt>
            <dd>{data.actor ?? '—'}</dd>
            <dt>Asset</dt>
            <dd>{data.asset ?? '—'}</dd>
            <dt>Source IP</dt>
            <dd className="mono">{data.ip ?? '—'}</dd>
            <dt>Source</dt>
            <dd>{data.source_label}</dd>
            <dt>Fingerprint</dt>
            <dd className="mono faint">{data.fingerprint}</dd>
            <dt>Raw hash</dt>
            <dd className="mono faint">{data.raw_hash}</dd>
          </dl>
          {data.detection_ids.length > 0 && (
            <div className="banner" data-tone="info">
              <div className="banner-body">
                This event is evidence for{' '}
                {data.detection_ids.map((did, i) => (
                  <span key={did}>
                    {i > 0 && ', '}
                    <Link to={`/detections?focus=${did}`}>detection {did.slice(0, 8)}</Link>
                  </span>
                ))}
                .
              </div>
            </div>
          )}
          <div>
            <div className="tabs" role="tablist" aria-label="Event representation">
              <button
                className="tab"
                role="tab"
                aria-selected={view === 'normalised'}
                onClick={() => setView('normalised')}
              >
                Normalised data
              </button>
              <button className="tab" role="tab" aria-selected={view === 'raw'} onClick={() => setView('raw')}>
                Raw record
              </button>
            </div>
            <pre className="code" style={{ marginTop: 12 }} tabIndex={0}>
              {JSON.stringify(view === 'normalised' ? data.data : data.raw, null, 2)}
            </pre>
            <p className="help" style={{ marginTop: 6 }}>
              Values that look like secrets are replaced with [REDACTED] at ingestion. Content is shown as text only.
            </p>
          </div>
        </>
      )}
    </Drawer>
  );
}

const RANGE_MS: Record<string, number> = {
  '15m': 15 * 60_000,
  '1h': 60 * 60_000,
  '24h': 24 * 60 * 60_000,
  '7d': 7 * 24 * 60 * 60_000,
};

export default function EventsPage() {
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState(params.get('q') ?? '');
  const debouncedQ = useDebounced(q, 350);
  const [follow, setFollow] = useState(true);
  const [pendingBatches, setPendingBatches] = useState(0);
  const [extra, setExtra] = useState<EventRecord[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const selected = params.get('event');
  const { subscribe } = useLiveStream();

  const range = params.get('range') ?? '';
  const sources = useApi((signal) => api.sources(signal), []);
  const filters: EventFilters = {
    kind: params.get('kind') ?? undefined,
    actor: params.get('actor') ?? undefined,
    asset: params.get('asset') ?? undefined,
    ip: params.get('ip') ?? undefined,
    origin: (params.get('origin') as EventFilters['origin']) ?? undefined,
    source_id: params.get('source') ?? undefined,
    q: params.get('q') ?? undefined,
    limit: PAGE,
  };
  const key = JSON.stringify(filters) + range;
  // Relative ranges are resolved when the query runs, so a reload moves the window forward.
  const withRange = (f: EventFilters): EventFilters =>
    RANGE_MS[range] ? { ...f, since: new Date(Date.now() - RANGE_MS[range]).toISOString() } : f;

  const first = useApi((signal) => api.events(withRange(filters), signal), [key]);

  useEffect(() => {
    setExtra([]);
    setCursor(first.data?.next_cursor ?? null);
  }, [first.data]);

  const setParam = useCallback(
    (name: string, value: string | null) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (value) next.set(name, value);
          else next.delete(name);
          return next;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  useEffect(() => {
    if ((params.get('q') ?? '') !== debouncedQ) setParam('q', debouncedQ || null);
  }, [debouncedQ, params, setParam]);

  const reloadFirst = first.reload;
  useEffect(() => {
    let timer: number | undefined;
    return subscribe((msg) => {
      if (msg.type !== 'ingest.batch' && msg.type !== 'data.purged' && msg.type !== 'stream.resync') return;
      if (follow) {
        window.clearTimeout(timer);
        timer = window.setTimeout(reloadFirst, 800);
      } else {
        setPendingBatches((n) => n + 1);
      }
    });
  }, [subscribe, follow, reloadFirst]);

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    try {
      const page = await api.events({ ...withRange(filters), cursor });
      setExtra((e) => [...e, ...page.items]);
      setCursor(page.next_cursor);
    } finally {
      setLoadingMore(false);
    }
  };

  const items = [...(first.data?.items ?? []), ...extra];
  const anyFilter = ['kind', 'actor', 'asset', 'ip', 'origin', 'source', 'range', 'q'].some((k) => params.get(k));

  return (
    <div className="page">
      <PageHeader
        title="Live events"
        sub="Normalised telemetry, newest first. Click a row for the full record and the raw input."
        actions={
          <>
            {!follow && pendingBatches > 0 && (
              <button
                className="btn btn-sm"
                onClick={() => {
                  setPendingBatches(0);
                  first.reload();
                }}
              >
                {pendingBatches} new {pendingBatches === 1 ? 'batch' : 'batches'}, refresh
              </button>
            )}
            <button
              className="btn"
              aria-pressed={follow}
              onClick={() => {
                setFollow((f) => !f);
                setPendingBatches(0);
              }}
            >
              <SwapIcon swapKey={follow ? 'pause' : 'play'}>{follow ? <Pause size={15} /> : <Play size={15} />}</SwapIcon>
              {follow ? 'Pause live updates' : 'Follow live'}
            </button>
          </>
        }
      />
      <Panel flush>
        <form className="filters" role="search" onSubmit={(e) => e.preventDefault()}>
          <div className="field grow">
            <label className="label" htmlFor="ev-q">
              Search
            </label>
            <div style={{ position: 'relative' }}>
              <Search
                size={15}
                aria-hidden
                style={{ position: 'absolute', left: 10, top: 10, color: 'var(--faint)' }}
              />
              <input
                id="ev-q"
                className="input"
                style={{ paddingLeft: 32 }}
                placeholder="Actor, asset, IP or kind"
                value={q}
                maxLength={128}
                onChange={(e) => setQ(e.target.value)}
              />
            </div>
          </div>
          <div className="field">
            <label className="label" htmlFor="ev-kind">
              Kind
            </label>
            <select
              id="ev-kind"
              className="select"
              value={params.get('kind') ?? ''}
              onChange={(e) => setParam('kind', e.target.value || null)}
            >
              <option value="">All kinds</option>
              {EVENT_KINDS.map((k) => (
                <option key={k} value={k}>
                  {KIND_LABEL[k]}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="label" htmlFor="ev-actor">
              Actor
            </label>
            <input
              id="ev-actor"
              className="input"
              defaultValue={params.get('actor') ?? ''}
              maxLength={128}
              onBlur={(e) => setParam('actor', e.target.value.trim() || null)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') setParam('actor', e.currentTarget.value.trim() || null);
              }}
            />
          </div>
          <div className="field">
            <label className="label" htmlFor="ev-origin">
              Origin
            </label>
            <select
              id="ev-origin"
              className="select"
              value={params.get('origin') ?? ''}
              onChange={(e) => setParam('origin', e.target.value || null)}
            >
              <option value="">All origins</option>
              <option value="demo">Synthetic only</option>
              <option value="imported">Imported only</option>
            </select>
          </div>
          <div className="field">
            <label className="label" htmlFor="ev-ip">
              Source IP
            </label>
            <input
              id="ev-ip"
              className="input"
              defaultValue={params.get('ip') ?? ''}
              maxLength={64}
              inputMode="decimal"
              onBlur={(e) => setParam('ip', e.target.value.trim() || null)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') setParam('ip', e.currentTarget.value.trim() || null);
              }}
            />
          </div>
          <div className="field">
            <label className="label" htmlFor="ev-source">
              Source
            </label>
            <select
              id="ev-source"
              className="select"
              value={params.get('source') ?? ''}
              onChange={(e) => setParam('source', e.target.value || null)}
            >
              <option value="">All sources</option>
              {(sources.data ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="label" htmlFor="ev-range">
              Time range
            </label>
            <select
              id="ev-range"
              className="select"
              value={range}
              onChange={(e) => setParam('range', e.target.value || null)}
            >
              <option value="">All time</option>
              <option value="15m">Last 15 minutes</option>
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
            </select>
          </div>
          {anyFilter && (
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => {
                setQ('');
                setParams(new URLSearchParams(), { replace: true });
              }}
            >
              Clear filters
            </button>
          )}
        </form>
        <ErrorState error={first.error} onRetry={first.reload} />
        {first.loading && !first.data && <LoadingBlock rows={10} />}
        {first.data && items.length === 0 && (
          <EmptyState title={anyFilter ? 'No events match these filters' : 'No events stored'}>
            {anyFilter ? (
              'Try a broader search or clear the filters.'
            ) : (
              <>
                Start the demo replay or import a file from <Link to="/data">Data sources</Link>.
              </>
            )}
          </EmptyState>
        )}
        {items.length > 0 && (
          <div className="table-wrap">
            <table className="data">
              <caption className="sr-only">Events, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Event time (UTC)</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Actor</th>
                  <th scope="col" className="hide-sm">
                    Asset
                  </th>
                  <th scope="col" className="hide-sm">
                    Source IP
                  </th>
                  <th scope="col" className="hide-sm">
                    Details
                  </th>
                  <th scope="col">
                    <span className="sr-only">Origin</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((ev) => (
                  <tr
                    key={ev.id}
                    className="clickable"
                    aria-selected={selected === ev.id}
                    onClick={() => setParam('event', ev.id)}
                  >
                    <td className="num" style={{ whiteSpace: 'nowrap' }}>
                      <button
                        className="row-link"
                        style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setParam('event', ev.id);
                        }}
                      >
                        {formatDateTime(ev.event_time).replace(' UTC', '')}
                      </button>
                    </td>
                    <td>
                      <span className="tag mono">{ev.kind}</span>
                    </td>
                    <td className="truncate" style={{ maxWidth: 180 }}>
                      {ev.actor ?? '—'}
                    </td>
                    <td className="hide-sm truncate" style={{ maxWidth: 160 }}>
                      {ev.asset ?? '—'}
                    </td>
                    <td className="hide-sm mono">{ev.ip ?? '—'}</td>
                    <td className="hide-sm truncate faint" style={{ maxWidth: 320 }}>
                      {summarise(ev)}
                    </td>
                    <td>
                      <DemoTag show={ev.is_demo} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {items.length > 0 && (
          <div className="panel-foot">
            <span className="faint">Showing {pluralise(items.length, 'event')}</span>
            <span className="spacer" />
            {cursor ? (
              <button className="btn btn-sm" onClick={loadMore} disabled={loadingMore}>
                {loadingMore ? 'Loading…' : 'Load older events'}
              </button>
            ) : (
              <span className="faint">End of results</span>
            )}
          </div>
        )}
      </Panel>
      {selected && <EventDrawer id={selected} onClose={() => setParam('event', null)} />}
    </div>
  );
}
