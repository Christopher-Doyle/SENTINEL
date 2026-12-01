import { FlaskConical, RotateCcw, Save } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../api/client';
import type { DryRunResult, RuleDetail, Severity } from '../api/types';
import { SEVERITIES } from '../api/types';
import { useToast } from '../components/Toast';
import { EmptyState, ErrorState, LoadingBlock, MetaLine, PageHeader, Panel, SeverityBadge } from '../components/ui';
import { useApi } from '../hooks/useApi';
import { useLiveRefresh } from '../hooks/useLiveStream';
import { displayValue, formatDateTime, formatTime, humanise, pluralise } from '../lib/format';

type Config = Record<string, number | boolean>;

function validate(rule: RuleDetail, config: Config): Record<string, string> {
  const errs: Record<string, string> = {};
  for (const p of rule.params) {
    const v = config[p.name];
    if (p.kind === 'bool') continue;
    if (typeof v !== 'number' || Number.isNaN(v)) {
      errs[p.name] = 'Enter a number.';
      continue;
    }
    if (p.kind === 'int' && !Number.isInteger(v)) errs[p.name] = 'Enter a whole number.';
    else if (p.minimum !== null && v < p.minimum) errs[p.name] = `Minimum is ${p.minimum}.`;
    else if (p.maximum !== null && v > p.maximum) errs[p.name] = `Maximum is ${p.maximum}.`;
  }
  return errs;
}

function RuleEditor({ ruleId, onSaved }: { ruleId: string; onSaved: () => void }) {
  const toast = useToast();
  const { data: rule, error, loading, reload, setData } = useApi((signal) => api.rule(ruleId, signal), [ruleId]);
  const [config, setConfig] = useState<Config>({});
  const [enabled, setEnabled] = useState(true);
  const [severity, setSeverity] = useState<Severity>('medium');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState<'save' | 'dry' | null>(null);
  const [dry, setDry] = useState<DryRunResult | null>(null);
  const [conflict, setConflict] = useState(false);
  const [serverErrors, setServerErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!rule) return;
    setConfig({ ...rule.config });
    setEnabled(rule.enabled);
    setSeverity(rule.severity);
    setNote('');
    setDry(null);
    setServerErrors({});
  }, [rule]);

  const errors = useMemo(() => (rule ? validate(rule, config) : {}), [rule, config]);
  const dirty =
    !!rule &&
    (enabled !== rule.enabled ||
      severity !== rule.severity ||
      rule.params.some((p) => config[p.name] !== rule.config[p.name]));

  if (error && !rule) return <ErrorState error={error} onRetry={reload} />;
  if (!rule || (loading && !rule)) return <LoadingBlock rows={8} />;

  const save = async () => {
    if (Object.keys(errors).length) return;
    setBusy('save');
    setServerErrors({});
    try {
      const updated = await api.updateRule(rule.id, {
        version: rule.version,
        enabled,
        severity,
        config,
        note: note.trim() || undefined,
      });
      setData(updated);
      setConflict(false);
      toast.success(`${rule.id} saved as version ${updated.version}. New events are evaluated with it.`);
      onSaved();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setConflict(true);
      else if (err instanceof ApiError && err.fields.length) {
        const mapped: Record<string, string> = {};
        err.fields.forEach((f) => (mapped[f.field.replace(/^config\./, '')] = f.message));
        setServerErrors(mapped);
      } else toast.apiError(err, 'Could not save the rule.');
    } finally {
      setBusy(null);
    }
  };

  const dryRun = async () => {
    if (Object.keys(errors).length) return;
    setBusy('dry');
    try {
      setDry(await api.dryRun(rule.id, { config, severity }));
    } catch (err) {
      toast.apiError(err, 'Dry run failed.');
    } finally {
      setBusy(null);
    }
  };

  const defaults: Config = Object.fromEntries(rule.params.map((p) => [p.name, p.default]));

  return (
    <div className="stack">
      <Panel
        title={
          <>
            <span className="mono" style={{ color: 'var(--muted)', marginRight: 8 }}>
              {rule.id}
            </span>
            {rule.name}
          </>
        }
        hint={`Version ${rule.version}`}
      >
        <div className="stack">
          <p className="muted">{rule.description}</p>
          <dl className="kv">
            <dt>Groups by</dt>
            <dd>{rule.entity}</dd>
            <dt>Reference</dt>
            <dd>{rule.attack_reference}</dd>
            <dt>Detections</dt>
            <dd className="num">{rule.detection_count}</dd>
            <dt>Last changed</dt>
            <dd className="num">{formatDateTime(rule.updated_at)}</dd>
          </dl>
          {conflict && (
            <div className="banner" data-tone="warn" role="alert">
              <div className="banner-body">
                <strong>Not saved.</strong> This rule was changed elsewhere since you opened it.
              </div>
              <button
                className="btn btn-sm"
                onClick={() => {
                  setConflict(false);
                  reload();
                }}
              >
                Reload rule
              </button>
            </div>
          )}
          <div className="row" style={{ gap: 24 }}>
            <label className="switch">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              {enabled ? 'Enabled' : 'Disabled'}
            </label>
            <div className="field" style={{ width: 180 }}>
              <label className="label" htmlFor="rule-sev">
                Base severity
              </label>
              <select
                id="rule-sev"
                className="select"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
              >
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                    {s === rule.default_severity ? ' (default)' : ''}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
            {rule.params.map((p) => {
              const id = `param-${p.name}`;
              const err = errors[p.name] ?? serverErrors[p.name];
              if (p.kind === 'bool') {
                return (
                  <label key={p.name} className="check" htmlFor={id}>
                    <input
                      id={id}
                      type="checkbox"
                      checked={Boolean(config[p.name])}
                      onChange={(e) => setConfig((c) => ({ ...c, [p.name]: e.target.checked }))}
                    />
                    <span>
                      {humanise(p.name)}
                      <span className="help" style={{ display: 'block' }}>
                        {p.description}
                      </span>
                    </span>
                  </label>
                );
              }
              return (
                <div className="field" key={p.name}>
                  <label className="label" htmlFor={id}>
                    {humanise(p.name)} <span className="faint">({p.unit})</span>
                  </label>
                  <input
                    id={id}
                    className="input num"
                    type="number"
                    inputMode={p.kind === 'int' ? 'numeric' : 'decimal'}
                    step={p.kind === 'int' ? 1 : 'any'}
                    min={p.minimum ?? undefined}
                    max={p.maximum ?? undefined}
                    value={Number.isNaN(config[p.name] as number) ? '' : String(config[p.name] ?? '')}
                    onChange={(e) =>
                      setConfig((c) => ({ ...c, [p.name]: e.target.value === '' ? Number.NaN : Number(e.target.value) }))
                    }
                    aria-invalid={err ? true : undefined}
                    aria-describedby={`${id}-help`}
                  />
                  <span className="help" id={`${id}-help`}>
                    {p.description} Range {p.minimum ?? '–'} to {p.maximum ?? '–'}, default {displayValue(p.default)}.
                  </span>
                  {err && <span className="field-error">{err}</span>}
                </div>
              );
            })}
          </div>
          <div className="field">
            <label className="label" htmlFor="rule-note">
              Change note (optional)
            </label>
            <input
              id="rule-note"
              className="input"
              maxLength={500}
              value={note}
              placeholder="Why are you changing this rule?"
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
        </div>
        <div className="row" style={{ marginTop: 20 }}>
          <button
            className="btn btn-primary"
            onClick={save}
            disabled={!dirty || busy !== null || Object.keys(errors).length > 0}
          >
            <Save size={15} aria-hidden />
            {busy === 'save' ? 'Saving…' : 'Save new version'}
          </button>
          <button className="btn" onClick={dryRun} disabled={busy !== null || Object.keys(errors).length > 0}>
            <FlaskConical size={15} aria-hidden />
            {busy === 'dry' ? 'Running…' : 'Dry run on demo scenario'}
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => {
              setConfig(defaults);
              setSeverity(rule.default_severity);
            }}
          >
            <RotateCcw size={15} aria-hidden />
            Restore defaults
          </button>
        </div>
      </Panel>

      {dry && (
        <Panel
          title="Dry run result"
          hint={`${dry.events_evaluated} synthetic events evaluated, nothing stored`}
          flush
          id="dry-run"
        >
          <p className="muted" style={{ padding: '12px 16px 0' }}>
            {dry.note}
          </p>
          {dry.detections.length === 0 ? (
            <EmptyState title="No detections with these settings">
              The rule would not fire on the seeded demo scenario.
            </EmptyState>
          ) : (
            <div className="table-wrap" style={{ marginTop: 8 }}>
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">Would detect</th>
                    <th scope="col">Severity</th>
                    <th scope="col" className="num">
                      Score
                    </th>
                    <th scope="col" className="num hide-md">
                      Evidence
                    </th>
                    <th scope="col" className="hide-md">
                      Window (UTC)
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {dry.detections.map((d, i) => (
                    <tr key={i}>
                      <td style={{ minWidth: 220 }}>
                        {d.title}
                        <span className="cell-sub">{d.rationale}</span>
                      </td>
                      <td>
                        <SeverityBadge severity={d.severity} />
                      </td>
                      <td className="num">{d.score}</td>
                      <td className="num hide-md">{d.evidence_count}</td>
                      <td className="hide-md num faint">
                        {formatTime(d.window_start)} to {formatTime(d.window_end)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      <Panel title="Revision history" flush>
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th scope="col" className="num">
                  Version
                </th>
                <th scope="col">Changed</th>
                <th scope="col">State</th>
                <th scope="col" className="hide-sm">
                  Thresholds
                </th>
                <th scope="col" className="hide-sm">
                  Note
                </th>
              </tr>
            </thead>
            <tbody>
              {rule.revisions.map((r) => (
                <tr key={r.version}>
                  <td className="num">v{r.version}</td>
                  <td className="num faint">
                    {formatDateTime(r.created_at)}
                    <span className="cell-sub">by {r.changed_by}</span>
                  </td>
                  <td>
                    <span className="row" style={{ gap: 6 }}>
                      <SeverityBadge severity={r.severity} />
                      <span className="faint">{r.enabled ? 'on' : 'off'}</span>
                    </span>
                  </td>
                  <td className="hide-sm mono faint" style={{ fontSize: '0.74rem' }}>
                    {Object.entries(r.config)
                      .map(([k, v]) => `${k}=${displayValue(v)}`)
                      .join(' ')}
                  </td>
                  <td className="hide-sm break">{r.note ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

export default function RulesPage() {
  const [params, setParams] = useSearchParams();
  const rules = useApi((signal) => api.rules(signal), []);
  useLiveRefresh(['rule.updated', 'detection.created'], rules.reload, 3000);
  const selected = params.get('rule') ?? rules.data?.[0]?.id ?? null;

  return (
    <div className="page">
      <PageHeader
        title="Detection rules"
        sub="Thresholds are versioned. Saving creates a new revision; existing detections keep the version that produced them."
      />
      <ErrorState error={rules.error} onRetry={rules.reload} />
      {rules.loading && !rules.data && <LoadingBlock rows={6} />}
      {rules.data && (
        <div className="grid grid-list-detail">
          <Panel title="Rules" flush>
            <nav aria-label="Detection rules">
              {rules.data.map((r) => (
                <button
                  key={r.id}
                  className="rule-card"
                  aria-current={r.id === selected ? 'true' : undefined}
                  onClick={() => setParams({ rule: r.id }, { replace: true })}
                >
                  <span style={{ minWidth: 0 }}>
                    <span className="mono faint" style={{ fontSize: 'var(--fs-xs)' }}>
                      {r.id}
                    </span>
                    <span className="list-title" style={{ display: 'block' }}>
                      {r.name}
                    </span>
                    <MetaLine className="list-meta">
                      <span>{r.enabled ? pluralise(r.detection_count, 'detection') : 'Disabled'}</span>
                      <span>Version {r.version}</span>
                    </MetaLine>
                  </span>
                  <SeverityBadge severity={r.severity} />
                </button>
              ))}
            </nav>
          </Panel>
          {selected && <RuleEditor key={selected} ruleId={selected} onSaved={rules.reload} />}
        </div>
      )}
    </div>
  );
}
