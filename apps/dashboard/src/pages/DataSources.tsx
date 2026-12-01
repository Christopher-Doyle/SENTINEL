import { FileUp, Pause, Play, PlayCircle, Square, Trash2, Upload } from 'lucide-react';
import { useRef, useState, type DragEvent } from 'react';
import { api } from '../api/client';
import type { ImportJob, Scenario } from '../api/types';
import { Drawer, Modal } from '../components/Overlay';
import { useToast } from '../components/Toast';
import { DemoTag, EmptyState, ErrorState, LoadingBlock, MetaLine, PageHeader, Panel } from '../components/ui';
import { useApi, useNow } from '../hooks/useApi';
import { useLiveRefresh } from '../hooks/useLiveStream';
import { formatBytes, formatDateTime, formatNumber, formatRelative, pluralise } from '../lib/format';

const SPEEDS = [1, 2, 4, 10, 30];

function ReplayPanel() {
  const toast = useToast();
  const state = useApi((signal) => api.replay(signal), []);
  useLiveRefresh(['replay.status', 'ingest.batch'], state.reload, 1000);
  const [scenario, setScenario] = useState<Scenario>('full-demo');
  const [seed, setSeed] = useState(42);
  const [speed, setSpeed] = useState(4);
  const [busy, setBusy] = useState(false);

  const current = state.data?.current;
  const active = current && (current.status === 'running' || current.status === 'paused');
  const chosen = state.data?.scenarios.find((s) => s.id === scenario);

  const act = async (fn: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await fn();
      toast.success(done);
      state.reload();
    } catch (err) {
      toast.apiError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      title="Synthetic demo replay"
      hint="Seeded and deterministic"
      footer={
        <span className="help">
          Replays generate fabricated users and RFC 5737 documentation IPs. Every replayed event and finding is
          labelled synthetic. Replaying the same scenario and seed again is idempotent: duplicates are skipped.
        </span>
      }
    >
      <ErrorState error={state.error} onRetry={state.reload} />
      {state.loading && !state.data && <LoadingBlock rows={3} />}
      {state.data && (
        <div className="stack">
          {active && current ? (
            <div className="stack-s" aria-live="polite">
              <div className="row">
                <strong>{current.scenario}</strong>
                <span className="tag mono">seed {current.seed}</span>
                <span className="tag">{current.speed}× speed</span>
                <span className="faint">{current.status}</span>
              </div>
              <div
                className="progress"
                role="progressbar"
                aria-label="Replay progress"
                aria-valuemin={0}
                aria-valuemax={current.events_total}
                aria-valuenow={current.events_emitted}
              >
                <span style={{ width: `${(current.events_emitted / Math.max(1, current.events_total)) * 100}%` }} />
              </div>
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <span className="num faint">
                  {formatNumber(current.events_emitted)} of {formatNumber(current.events_total)} events emitted
                </span>
                <div className="row">
                  {current.status === 'running' ? (
                    <button
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => act(() => api.replayControl('pause'), 'Replay paused.')}
                    >
                      <Pause size={14} aria-hidden /> Pause
                    </button>
                  ) : (
                    <button
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => act(() => api.replayControl('resume'), 'Replay resumed.')}
                    >
                      <Play size={14} aria-hidden /> Resume
                    </button>
                  )}
                  <button
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={() => act(() => api.replayControl('stop'), 'Replay stopped.')}
                  >
                    <Square size={14} aria-hidden /> Stop
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <>
              <div className="grid replay-grid" style={{ alignItems: 'end' }}>
                <div className="field">
                  <label className="label" htmlFor="rp-scenario">
                    Scenario
                  </label>
                  <select
                    id="rp-scenario"
                    className="select"
                    value={scenario}
                    onChange={(e) => setScenario(e.target.value as Scenario)}
                  >
                    {state.data.scenarios.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.title}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label className="label" htmlFor="rp-seed">
                    Seed
                  </label>
                  <input
                    id="rp-seed"
                    className="input num"
                    type="number"
                    min={0}
                    max={2147483647}
                    value={seed}
                    onChange={(e) => setSeed(Math.max(0, Math.floor(Number(e.target.value) || 0)))}
                  />
                </div>
                <div className="field">
                  <label className="label" htmlFor="rp-speed">
                    Speed
                  </label>
                  <select
                    id="rp-speed"
                    className="select"
                    value={speed}
                    onChange={(e) => setSpeed(Number(e.target.value))}
                  >
                    {SPEEDS.map((s) => (
                      <option key={s} value={s}>
                        {s}×
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              {chosen && (
                <p className="muted" style={{ fontSize: 'var(--fs-sm)' }}>
                  {chosen.description} Covers {chosen.duration_minutes} minutes of simulated activity.
                </p>
              )}
              <div>
                <button
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() =>
                    act(
                      () => api.startReplay(scenario, seed, speed),
                      'Replay started. Synthetic events are being generated.',
                    )
                  }
                >
                  <PlayCircle size={16} aria-hidden /> Start replay
                </button>
              </div>
            </>
          )}
          {state.data.recent.length > 0 && (
            <div>
              <div className="section-title">Recent runs</div>
              <ul className="sev-list">
                {state.data.recent.slice(0, 4).map((r) => (
                  <li key={r.replay_id}>
                    <span>{r.scenario}</span>
                    <span className="tag mono">seed {r.seed}</span>
                    <span className="faint">{r.status}</span>
                    <MetaLine className="count faint">
                      <span>
                        {formatNumber(r.events_emitted)}/{formatNumber(r.events_total)}
                      </span>
                      <span>{formatDateTime(r.started_at)}</span>
                    </MetaLine>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

function ImportPanel({ onQueued }: { onQueued: () => void }) {
  const toast = useToast();
  const local = useApi((signal) => api.localFiles(signal), []);
  const [file, setFile] = useState<File | null>(null);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);
  const [consentError, setConsentError] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const pick = (f: File | undefined | null) => {
    if (!f) return;
    if (!/\.(jsonl|ndjson|csv)$/i.test(f.name)) {
      toast.error('Only .jsonl, .ndjson or .csv files can be imported.');
      return;
    }
    setFile(f);
  };

  const requireConsent = () => {
    if (!consent) {
      setConsentError(true);
      return false;
    }
    return true;
  };

  const upload = async () => {
    if (!file || !requireConsent()) return;
    setBusy(true);
    try {
      await api.uploadImport(file);
      toast.success(`${file.name} queued for import.`);
      setFile(null);
      if (inputRef.current) inputRef.current.value = '';
      onQueued();
    } catch (err) {
      toast.apiError(err, 'Upload failed.');
    } finally {
      setBusy(false);
    }
  };

  const importLocal = async (filename: string) => {
    if (!requireConsent()) return;
    setBusy(true);
    try {
      await api.importLocal(filename);
      toast.success(`${filename} queued for import.`);
      onQueued();
    } catch (err) {
      toast.apiError(err, 'Import failed.');
    } finally {
      setBusy(false);
    }
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    pick(e.dataTransfer.files[0]);
  };

  return (
    <Panel title="Import telemetry" hint="JSONL or CSV, up to 25 MB">
      <div className="stack">
        <div
          className="dropzone"
          data-over={over}
          onDragOver={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={onDrop}
        >
          <FileUp size={24} aria-hidden />
          <span>{file ? `${file.name} (${formatBytes(file.size)})` : 'Drop a file here, or'}</span>
          <label className="btn btn-sm" htmlFor="import-file">
            Choose file
          </label>
          <input
            id="import-file"
            ref={inputRef}
            type="file"
            accept=".jsonl,.ndjson,.csv"
            className="sr-only"
            onChange={(e) => pick(e.target.files?.[0])}
          />
        </div>
        <label className="check">
          <input
            type="checkbox"
            checked={consent}
            onChange={(e) => {
              setConsent(e.target.checked);
              setConsentError(false);
            }}
            aria-invalid={consentError ? true : undefined}
            aria-describedby="consent-help"
          />
          <span>
            I am authorised to import and analyse this telemetry.
            <span className="help" id="consent-help" style={{ display: 'block' }}>
              Rows are validated, normalised and stored locally. Values that look like secrets are redacted.
            </span>
          </span>
        </label>
        {consentError && (
          <span className="field-error" role="alert">
            Confirm you are authorised before importing.
          </span>
        )}
        <div>
          <button className="btn btn-primary" onClick={upload} disabled={!file || busy}>
            <Upload size={15} aria-hidden /> Upload and import
          </button>
        </div>
        <div>
          <div className="section-title">Bundled sample files</div>
          <p className="help" style={{ marginBottom: 8 }}>
            Synthetic samples in <code>fixtures/imports</code>, including deliberately malformed and hostile rows that
            exercise validation.
          </p>
          <ErrorState error={local.error} onRetry={local.reload} />
          {local.data && local.data.length === 0 && <p className="faint">No files in the import folder.</p>}
          <ul className="sev-list">
            {(local.data ?? []).map((f) => (
              <li key={f.filename}>
                <span className="mono truncate" title={f.filename}>
                  {f.filename}
                </span>
                <span className="faint">{formatBytes(f.size_bytes)}</span>
                <button
                  className="btn btn-sm"
                  style={{ marginLeft: 'auto' }}
                  disabled={busy}
                  onClick={() => importLocal(f.filename)}
                >
                  Import
                </button>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </Panel>
  );
}

function ImportDrawer({ job, onClose }: { job: ImportJob; onClose: () => void }) {
  const { data, error, loading, reload } = useApi((signal) => api.importDetail(job.id, signal), [job.id]);
  return (
    <Drawer title={job.filename} onClose={onClose}>
      <dl className="kv">
        <dt>Status</dt>
        <dd>{job.status}</dd>
        <dt>Format</dt>
        <dd>{job.file_format}</dd>
        <dt>Size</dt>
        <dd>{formatBytes(job.size_bytes)}</dd>
        <dt>SHA-256</dt>
        <dd className="mono faint">{job.sha256}</dd>
        <dt>Rows</dt>
        <dd className="num">
          {formatNumber(job.rows_total)} read: {formatNumber(job.accepted)} accepted, {formatNumber(job.duplicates)}{' '}
          duplicates, {formatNumber(job.rejected)} rejected
        </dd>
        {job.error && (
          <>
            <dt>Error</dt>
            <dd>{job.error}</dd>
          </>
        )}
      </dl>
      <ErrorState error={error} onRetry={reload} />
      {loading && !data && <LoadingBlock rows={4} />}
      {data && (
        <div>
          <div className="section-title">Rejected rows</div>
          {data.rejects.length === 0 ? (
            <p className="faint">Every row passed validation.</p>
          ) : (
            <div className="table-wrap" style={{ border: '1px solid var(--line)', borderRadius: 6 }}>
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col" className="num">
                      Line
                    </th>
                    <th scope="col">Field</th>
                    <th scope="col">Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rejects.map((r, i) => (
                    <tr key={i}>
                      <td className="num">{r.line_no}</td>
                      <td className="mono">{r.field}</td>
                      <td>
                        {r.reason}
                        {r.excerpt && <span className="cell-sub mono break">{r.excerpt}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data.rejects_truncated && (
            <p className="help" style={{ marginTop: 8 }}>
              Only the first rejected rows are stored.
            </p>
          )}
        </div>
      )}
    </Drawer>
  );
}

function PurgePanel({ onPurged }: { onPurged: () => void }) {
  const toast = useToast();
  const [scope, setScope] = useState<'demo' | 'imported' | 'all' | null>(null);
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const expected = scope ? `PURGE ${scope.toUpperCase()}` : '';
  const LABEL = { demo: 'synthetic demo data', imported: 'imported data', all: 'all stored data' } as const;

  const run = async () => {
    if (!scope || typed !== expected) return;
    setBusy(true);
    try {
      const r = await api.purge(scope, typed);
      toast.success(
        `Deleted ${pluralise(r.events_deleted, 'event')}, ${pluralise(r.detections_deleted, 'detection')} and ${pluralise(r.incidents_deleted, 'incident')}.`,
      );
      setScope(null);
      setTyped('');
      onPurged();
    } catch (err) {
      toast.apiError(err, 'Purge failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel title="Delete stored data" hint="Permanent">
      <div className="stack">
        <p className="muted">
          Removes events, detections and incidents. Rule configuration and the audit log are kept; the purge itself is
          recorded in the audit log.
        </p>
        <div className="row">
          <button className="btn btn-danger" onClick={() => setScope('demo')}>
            <Trash2 size={15} aria-hidden /> Delete demo data
          </button>
          <button className="btn btn-danger" onClick={() => setScope('imported')}>
            Delete imported data
          </button>
          <button className="btn btn-danger" onClick={() => setScope('all')}>
            Delete everything
          </button>
        </div>
      </div>
      {scope && (
        <Modal
          title={`Delete ${LABEL[scope]}?`}
          onClose={() => {
            setScope(null);
            setTyped('');
          }}
          footer={
            <>
              <button className="btn btn-ghost" onClick={() => setScope(null)}>
                Cancel
              </button>
              <button className="btn btn-danger" onClick={run} disabled={typed !== expected || busy}>
                {busy ? 'Deleting…' : 'Delete permanently'}
              </button>
            </>
          }
        >
          <p>This cannot be undone. Incidents and their analyst notes will be removed along with the evidence.</p>
          <div className="field">
            <label className="label" htmlFor="purge-confirm">
              Type <code>{expected}</code> to confirm
            </label>
            <input
              id="purge-confirm"
              className="input mono"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              data-autofocus
            />
          </div>
        </Modal>
      )}
    </Panel>
  );
}

export default function DataSourcesPage() {
  const now = useNow();
  const imports = useApi((signal) => api.imports(signal), []);
  const sources = useApi((signal) => api.sources(signal), []);
  useLiveRefresh(['import.status', 'ingest.batch', 'data.purged'], () => {
    imports.reload();
    sources.reload();
  }, 1500);
  const [openJob, setOpenJob] = useState<ImportJob | null>(null);

  return (
    <div className="page">
      <PageHeader
        title="Data sources"
        sub="Generate synthetic telemetry or import files you are authorised to analyse. Everything stays on this machine."
      />
      <div className="grid grid-2" style={{ alignItems: 'start' }}>
        <ReplayPanel />
        <ImportPanel onQueued={imports.reload} />
      </div>
      <Panel title="Import history" flush>
        <ErrorState error={imports.error} onRetry={imports.reload} />
        {imports.loading && !imports.data && <LoadingBlock rows={4} />}
        {imports.data && imports.data.length === 0 && (
          <EmptyState title="No imports yet">Upload a file or import a bundled sample above.</EmptyState>
        )}
        {imports.data && imports.data.length > 0 && (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">File</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">
                    Accepted
                  </th>
                  <th scope="col" className="num">
                    Duplicates
                  </th>
                  <th scope="col" className="num">
                    Rejected
                  </th>
                  <th scope="col" className="hide-sm">
                    Started
                  </th>
                </tr>
              </thead>
              <tbody>
                {imports.data.map((job) => (
                  <tr key={job.id} className="clickable" onClick={() => setOpenJob(job)}>
                    <td>
                      <button
                        className="row-link mono"
                        style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpenJob(job);
                        }}
                      >
                        {job.filename}
                      </button>
                      <span className="cell-sub">
                        {job.origin === 'local' ? 'Bundled sample' : 'Upload'}, {formatBytes(job.size_bytes)}
                      </span>
                    </td>
                    <td>{job.status}</td>
                    <td className="num">{formatNumber(job.accepted)}</td>
                    <td className="num">{formatNumber(job.duplicates)}</td>
                    <td className="num" style={job.rejected > 0 ? { color: 'var(--sev-medium)' } : undefined}>
                      {formatNumber(job.rejected)}
                    </td>
                    <td className="hide-sm faint">{formatRelative(job.created_at, now)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Sources" flush>
        {sources.data && sources.data.length === 0 && <EmptyState title="No sources yet" />}
        {sources.data && sources.data.length > 0 && (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">Source</th>
                  <th scope="col">Kind</th>
                  <th scope="col" className="num">
                    Events
                  </th>
                  <th scope="col" className="hide-sm">
                    Created
                  </th>
                </tr>
              </thead>
              <tbody>
                {sources.data.map((s) => (
                  <tr key={s.id}>
                    <td>
                      {s.label} <DemoTag show={s.is_demo} />
                    </td>
                    <td className="mono">{s.kind}</td>
                    <td className="num">{formatNumber(s.event_count)}</td>
                    <td className="hide-sm faint">{formatDateTime(s.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <PurgePanel
        onPurged={() => {
          imports.reload();
          sources.reload();
        }}
      />
      {openJob && <ImportDrawer job={openJob} onClose={() => setOpenJob(null)} />}
    </div>
  );
}
