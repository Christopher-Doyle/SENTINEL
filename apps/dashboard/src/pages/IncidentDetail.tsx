import { ArrowLeft, FileDown, MessageSquarePlus, RefreshCw, UserRound } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiError, api } from '../api/client';
import type { IncidentDetail, IncidentPatch, Resolution, Status, TimelineEntry } from '../api/types';
import { RESOLUTIONS } from '../api/types';
import { DetectionCard } from '../components/DetectionCard';
import { Modal } from '../components/Overlay';
import { useToast } from '../components/Toast';
import { DemoTag, ErrorState, LoadingBlock, Panel, Score, SeverityBadge, StatusBadge } from '../components/ui';
import { useApi } from '../hooks/useApi';
import { useLiveStream } from '../hooks/useLiveStream';
import {
  formatDateTime,
  formatDuration,
  formatTime,
  pluralise,
  RESOLUTION_LABEL,
  STATUS_LABEL,
  TRANSITION_VERB,
} from '../lib/format';
import { EventDrawer } from './Events';

const FLOW: Status[] = ['open', 'acknowledged', 'investigating', 'resolved'];

function Stepper({ status }: { status: Status }) {
  const effective: Status = status === 'reopened' ? 'investigating' : status;
  const idx = FLOW.indexOf(effective);
  return (
    <ol className="stepper" aria-label="Incident lifecycle">
      {FLOW.map((s, i) => (
        <li
          key={s}
          data-state={i < idx ? 'done' : i === idx ? 'current' : 'todo'}
          aria-current={i === idx ? 'step' : undefined}
        >
          <span className="step-dot" aria-hidden />
          {s === 'investigating' && status === 'reopened' ? 'Reopened' : STATUS_LABEL[s]}
        </li>
      ))}
    </ol>
  );
}

type Group = { kind: 'single'; entry: TimelineEntry } | { kind: 'run'; entries: TimelineEntry[] };

/** Collapse runs of identical evidence events so detections and analyst actions stay visible. */
export function groupTimeline(entries: TimelineEntry[]): Group[] {
  const out: Group[] = [];
  for (const entry of entries) {
    const last = out[out.length - 1];
    if (entry.type === 'event' && last) {
      const lastEntry = last.kind === 'run' ? last.entries[0] : last.entry;
      if (lastEntry && lastEntry.type === 'event' && lastEntry.title === entry.title) {
        if (last.kind === 'run') last.entries.push(entry);
        else out[out.length - 1] = { kind: 'run', entries: [lastEntry, entry] };
        continue;
      }
    }
    out.push({ kind: 'single', entry });
  }
  return out;
}

function TimelineItem({ entry, onOpenEvent }: { entry: TimelineEntry; onOpenEvent: (id: string) => void }) {
  return (
    <li className="tl-item" data-type={entry.type} data-sev={entry.severity ?? undefined}>
      <span className="tl-dot" aria-hidden />
      <div style={{ minWidth: 0 }}>
        <div className="tl-time">
          {formatTime(entry.at)} <span className="sr-only">{entry.type}</span>
        </div>
        {entry.type === 'event' ? (
          <button
            className="tl-title"
            style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer', textAlign: 'left' }}
            onClick={() => onOpenEvent(entry.ref_id)}
          >
            {entry.title}
          </button>
        ) : (
          <div className="tl-title">{entry.title}</div>
        )}
        {entry.detail && <div className="tl-detail">{entry.detail}</div>}
      </div>
    </li>
  );
}

function Timeline({ entries, onOpenEvent }: { entries: TimelineEntry[]; onOpenEvent: (id: string) => void }) {
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const groups = groupTimeline(entries);
  return (
    <ol className="timeline" aria-label="Incident timeline">
      {groups.map((g, i) => {
        if (g.kind === 'single') return <TimelineItem key={i} entry={g.entry} onOpenEvent={onOpenEvent} />;
        const first = g.entries[0]!;
        const last = g.entries[g.entries.length - 1]!;
        if (expanded.has(i)) {
          return g.entries.map((e, j) => <TimelineItem key={`${i}-${j}`} entry={e} onOpenEvent={onOpenEvent} />);
        }
        return (
          <li key={i} className="tl-item" data-type="event">
            <span className="tl-dot" aria-hidden />
            <div>
              <div className="tl-time">
                {formatTime(first.at)} to {formatTime(last.at)}
              </div>
              <div className="tl-title">
                {first.title} ×{g.entries.length}
              </div>
              <button
                className="btn btn-ghost btn-sm"
                style={{ marginLeft: -10 }}
                onClick={() => setExpanded((s) => new Set(s).add(i))}
              >
                Show all {g.entries.length} events
              </button>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

type Dialog = { type: 'transition'; to: Status } | { type: 'assign' } | { type: 'note' } | null;

function WorkflowDialog({
  dialog,
  incident,
  onClose,
  onSubmit,
}: {
  dialog: NonNullable<Dialog>;
  incident: IncidentDetail;
  onClose: () => void;
  onSubmit: (patch: Omit<IncidentPatch, 'version'>) => Promise<ApiError | null>;
}) {
  const [note, setNote] = useState('');
  const [assignee, setAssignee] = useState(incident.assignee ?? 'owner');
  const [resolution, setResolution] = useState<Resolution | ''>('');
  const [busy, setBusy] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const to = dialog.type === 'transition' ? dialog.to : null;
  const needsNote = to === 'resolved' || to === 'reopened';
  const title =
    dialog.type === 'assign'
      ? 'Assign incident'
      : dialog.type === 'note'
        ? 'Add investigation note'
        : `${TRANSITION_VERB[to!]} incident`;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (to === 'resolved' && !resolution) errs.resolution = 'Choose how this incident was resolved.';
    if ((needsNote || dialog.type === 'note') && !note.trim()) errs.note = 'A note is required.';
    if (dialog.type === 'assign' && !/^[a-z0-9][a-z0-9._@-]{0,63}$/i.test(assignee.trim()))
      errs.assignee = "Use 1–64 letters, digits, '.', '_', '@' or '-'.";
    setFieldErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    const patch: Omit<IncidentPatch, 'version'> = {};
    if (to) patch.status = to;
    if (to === 'resolved' && resolution) patch.resolution = resolution;
    if (dialog.type === 'assign') patch.assignee = assignee.trim();
    if (note.trim()) patch.note = note.trim();
    const err = await onSubmit(patch);
    setBusy(false);
    if (err) {
      const mapped: Record<string, string> = {};
      err.fields.forEach((f) => (mapped[f.field] = f.message));
      setFieldErrors(mapped);
    }
  };

  const submitLabel =
    dialog.type === 'assign' ? 'Assign' : dialog.type === 'note' ? 'Add note' : TRANSITION_VERB[to!];

  return (
    <Modal
      title={title}
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost" onClick={onClose} type="button">
            Cancel
          </button>
          <button className="btn btn-primary" type="submit" form="workflow-form" disabled={busy}>
            {busy ? 'Saving…' : submitLabel}
          </button>
        </>
      }
    >
      <form id="workflow-form" className="stack" onSubmit={submit} noValidate>
        {to === 'resolved' && (
          <div className="field">
            <label className="label" htmlFor="wf-resolution">
              Resolution
            </label>
            <select
              id="wf-resolution"
              className="select"
              value={resolution}
              onChange={(e) => setResolution(e.target.value as Resolution)}
              aria-invalid={fieldErrors.resolution ? true : undefined}
              data-autofocus
            >
              <option value="">Choose a resolution</option>
              {RESOLUTIONS.map((r) => (
                <option key={r} value={r}>
                  {RESOLUTION_LABEL[r]}
                </option>
              ))}
            </select>
            {fieldErrors.resolution && <span className="field-error">{fieldErrors.resolution}</span>}
          </div>
        )}
        {dialog.type === 'assign' && (
          <div className="field">
            <label className="label" htmlFor="wf-assignee">
              Assignee
            </label>
            <input
              id="wf-assignee"
              className="input"
              value={assignee}
              maxLength={64}
              onChange={(e) => setAssignee(e.target.value)}
              aria-invalid={fieldErrors.assignee ? true : undefined}
              data-autofocus
            />
            <span className="help">An analyst handle. SENTINEL is single-owner, so this is a label for tracking.</span>
            {fieldErrors.assignee && <span className="field-error">{fieldErrors.assignee}</span>}
          </div>
        )}
        <div className="field">
          <label className="label" htmlFor="wf-note">
            {needsNote || dialog.type === 'note' ? 'Note' : 'Note (optional)'}
          </label>
          <textarea
            id="wf-note"
            className="textarea"
            value={note}
            maxLength={4000}
            onChange={(e) => setNote(e.target.value)}
            aria-invalid={fieldErrors.note ? true : undefined}
            placeholder={
              to === 'resolved'
                ? 'What did you find, and why is this the right resolution?'
                : to === 'reopened'
                  ? 'Why is this incident being reopened?'
                  : 'Findings, next steps or context for the audit trail.'
            }
            {...(dialog.type === 'note' || to === 'reopened' || to === 'acknowledged' || to === 'investigating'
              ? { 'data-autofocus': true }
              : {})}
          />
          {fieldErrors.note && <span className="field-error">{fieldErrors.note}</span>}
          <span className="help">Notes are stored in the append-only audit trail and cannot be edited later.</span>
        </div>
      </form>
    </Modal>
  );
}

export default function IncidentDetailPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const { data, error, loading, reload, setData } = useApi((signal) => api.incident(id, signal), [id]);
  const [dialog, setDialog] = useState<Dialog>(null);
  const [conflict, setConflict] = useState(false);
  const [staleRemote, setStaleRemote] = useState(false);
  const [eventId, setEventId] = useState<string | null>(null);
  const { subscribe } = useLiveStream();

  // Another tab or a new correlated detection changed this incident: offer a refresh
  // instead of swapping content under the analyst's cursor.
  useEffect(
    () =>
      subscribe((msg) => {
        if (msg.type === 'incident.updated' && msg.resource_id === id) {
          const v = Number(msg.payload.version);
          setStaleRemote((prev) => prev || (data !== undefined && v > data.version));
        }
      }),
    [subscribe, id, data],
  );

  const patch = async (body: Omit<IncidentPatch, 'version'>): Promise<ApiError | null> => {
    if (!data) return null;
    try {
      const updated = await api.patchIncident(data.id, { version: data.version, ...body });
      setData(updated);
      setDialog(null);
      setConflict(false);
      setStaleRemote(false);
      if (body.status) toast.success(`Incident ${STATUS_LABEL[body.status].toLowerCase()}.`);
      else if (body.assignee) toast.success(`Assigned to ${updated.assignee}.`);
      else toast.success('Note added.');
      return null;
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setConflict(true);
        setDialog(null);
        return null;
      }
      if (err instanceof ApiError && (err.status === 400 || err.status === 422) && err.fields.length) return err;
      toast.apiError(err, 'Could not update the incident.');
      return err instanceof ApiError ? err : null;
    }
  };

  if (error && !data) {
    return (
      <div className="page">
        <Link className="back-link" to="/incidents">
          <ArrowLeft size={14} aria-hidden /> Incidents
        </Link>
        {error.status === 404 ? (
          <div className="banner" data-tone="warn" role="alert">
            <div className="banner-body">
              <strong>Incident not found.</strong> It may have been purged with demo data.
            </div>
          </div>
        ) : (
          <ErrorState error={error} onRetry={reload} />
        )}
      </div>
    );
  }
  if (!data) {
    return (
      <div className="page">
        <LoadingBlock rows={10} label="Loading incident" />
      </div>
    );
  }

  const transitions = data.allowed_transitions;

  return (
    <div className="page">
      <div className="incident-head">
        <Link className="back-link" to="/incidents">
          <ArrowLeft size={14} aria-hidden /> Incidents
        </Link>
        <div className="row" style={{ alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
          <div style={{ minWidth: 0, flex: 1 }}>
            <h1 className="break">{data.title}</h1>
            <div className="incident-meta" style={{ marginTop: 10 }}>
              <SeverityBadge severity={data.severity} />
              <StatusBadge status={data.status} />
              {data.resolution && <span className="tag">{RESOLUTION_LABEL[data.resolution]}</span>}
              <DemoTag show={data.is_demo} />
              <span>
                <UserRound size={14} aria-hidden style={{ verticalAlign: -2 }} />{' '}
                {data.assignee ?? 'Unassigned'}
              </span>
              <span className="num">
                {formatDateTime(data.first_seen)} for {formatDuration(data.first_seen, data.last_seen)}
              </span>
            </div>
          </div>
          <div className="risk-dial" title="Explainable risk score (0–100), not a probability">
            <span className="muted" style={{ fontSize: 'var(--fs-sm)', marginRight: 6 }}>
              Risk
            </span>
            <strong>{data.risk_score}</strong>
            <span className="faint">/100</span>
          </div>
        </div>
      </div>

      {(conflict || staleRemote) && (
        <div className="banner" data-tone="warn" role="alert">
          <RefreshCw size={18} aria-hidden />
          <div className="banner-body">
            {conflict ? (
              <>
                <strong>Not saved.</strong> This incident changed after you opened it. Reload to see the latest version,
                then try again.
              </>
            ) : (
              <>This incident was updated elsewhere. Reload to see the latest version.</>
            )}
          </div>
          <button
            className="btn btn-sm"
            onClick={() => {
              setConflict(false);
              setStaleRemote(false);
              reload();
            }}
          >
            Reload incident
          </button>
        </div>
      )}

      <div className="workflow-bar">
        <Stepper status={data.status} />
        <span className="spacer" />
        {transitions.map((to) => (
          <button
            key={to}
            className={`btn btn-sm ${to === 'resolved' || to === 'acknowledged' || to === 'investigating' ? 'btn-primary' : ''}`}
            onClick={() => {
              if (to === 'resolved' || to === 'reopened') setDialog({ type: 'transition', to });
              else void patch({ status: to });
            }}
          >
            {TRANSITION_VERB[to]}
          </button>
        ))}
        {data.status !== 'resolved' && (
          <button className="btn btn-sm" onClick={() => setDialog({ type: 'assign' })}>
            <UserRound size={14} aria-hidden />
            {data.assignee ? 'Reassign' : 'Assign'}
          </button>
        )}
        <button className="btn btn-sm" onClick={() => setDialog({ type: 'note' })}>
          <MessageSquarePlus size={14} aria-hidden />
          Add note
        </button>
        <Link className="btn btn-sm" to={`/reports?incident=${data.id}`}>
          <FileDown size={14} aria-hidden />
          Export report
        </Link>
      </div>

      <div className="grid grid-main-side">
        <div className="stack">
          <section aria-labelledby="dets-title">
            <div className="row" style={{ marginBottom: 12 }}>
              <h2 id="dets-title">Detections</h2>
              <span className="faint">
                {data.detection_count} correlated, {pluralise(data.event_count, 'evidence event')}
              </span>
            </div>
            {data.detections.map((d) => (
              <DetectionCard key={d.id} detection={d} onOpenEvent={setEventId} />
            ))}
          </section>
          <Panel title="Analyst activity" hint="Append-only" flush>
            {data.actions.length === 0 ? (
              <p className="muted" style={{ padding: 16 }}>
                No analyst actions yet.
              </p>
            ) : (
              <ul className="list">
                {data.actions.map((a) => (
                  <li key={a.id}>
                    <div className="row" style={{ justifyContent: 'space-between' }}>
                      <span className="list-title">
                        {a.from_status && a.to_status && a.from_status !== a.to_status
                          ? `${STATUS_LABEL[a.from_status as Status] ?? a.from_status} → ${STATUS_LABEL[a.to_status as Status] ?? a.to_status}`
                          : a.action.replace(/_/g, ' ')}
                      </span>
                      <span className="faint num" style={{ fontSize: 'var(--fs-xs)' }}>
                        {formatDateTime(a.created_at)}
                      </span>
                    </div>
                    <div className="list-meta">by {a.actor}</div>
                    {a.note && (
                      <p className="break" style={{ marginTop: 6, whiteSpace: 'pre-wrap', fontSize: 'var(--fs-sm)' }}>
                        {a.note}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
        <div className="stack">
          <Panel title="Risk score" hint="Explainable, not a probability">
            <ul className="score-lines">
              {(data.score_breakdown.components ?? []).map((c, i) => (
                <li key={i}>
                  <span className="pts">{i > 0 && c.points > 0 ? `+${c.points}` : c.points}</span>
                  <span>
                    {c.label}
                    <span className="why">{c.reason}</span>
                  </span>
                </li>
              ))}
            </ul>
            <div className="row" style={{ marginTop: 12 }}>
              <span className="muted">Total</span>
              <span className="spacer" />
              <Score value={data.risk_score} />
            </div>
          </Panel>
          <Panel title="Entities">
            <dl className="kv">
              <dt>Actors</dt>
              <dd>{data.actors.join(', ') || '—'}</dd>
              <dt>Assets</dt>
              <dd>{data.assets.join(', ') || '—'}</dd>
              <dt>Source IPs</dt>
              <dd className="mono">{data.ips.join(', ') || '—'}</dd>
              <dt>Rules</dt>
              <dd className="mono">{data.rule_ids.join(', ')}</dd>
            </dl>
            {data.is_demo && (
              <p className="help" style={{ marginTop: 12 }}>
                Fabricated identities and documentation-range IPs (RFC 5737) from the synthetic replay.
              </p>
            )}
          </Panel>
          <Panel title="Timeline" hint="UTC" flush>
            <Timeline entries={data.timeline} onOpenEvent={setEventId} />
          </Panel>
        </div>
      </div>

      {dialog && <WorkflowDialog dialog={dialog} incident={data} onClose={() => setDialog(null)} onSubmit={patch} />}
      {eventId && <EventDrawer id={eventId} onClose={() => setEventId(null)} />}
      {loading && <span className="sr-only">Refreshing incident</span>}
    </div>
  );
}
