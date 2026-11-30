import type { DetectionDetail, EventRecord } from '../api/types';
import { displayValue, formatDateTime, formatDuration, formatTime, humanise } from '../lib/format';
import { DemoTag, Score, SeverityBadge } from './ui';

/** Observed values the rule measured, side by side with the thresholds it was configured with. */
export function Measurements({ detection }: { detection: DetectionDetail }) {
  const observed = detection.explanation.observed ?? {};
  const thresholds = detection.explanation.thresholds ?? {};
  return (
    <div className="det-grid">
      <div>
        <div className="section-title">Observed</div>
        <dl className="measure">
          {Object.entries(observed).map(([k, v]) => (
            <div key={k} style={{ display: 'contents' }}>
              <dt>{humanise(k)}</dt>
              <dd>{displayValue(v)}</dd>
            </div>
          ))}
          <dt>Window</dt>
          <dd>{formatDuration(detection.window_start, detection.window_end)}</dd>
        </dl>
      </div>
      <div>
        <div className="section-title">Rule thresholds (v{detection.rule_version})</div>
        <dl className="measure">
          {Object.entries(thresholds).map(([k, v]) => (
            <div key={k} style={{ display: 'contents' }}>
              <dt>{humanise(k)}</dt>
              <dd>{displayValue(v)}</dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  );
}

export function ScoreBreakdownList({ detection }: { detection: DetectionDetail }) {
  const components = detection.score_breakdown.components ?? [];
  return (
    <div>
      <div className="section-title">How the score of {detection.score} was built</div>
      <ul className="score-lines">
        {components.map((c, i) => (
          <li key={`${c.label}-${i}`}>
            <span className="pts">{c.points > 0 && i > 0 ? `+${c.points}` : c.points}</span>
            <span>
              {c.label}
              <span className="why">{c.reason}</span>
            </span>
          </li>
        ))}
      </ul>
      {detection.score_breakdown.severity_reason && (
        <p className="help" style={{ marginTop: 8 }}>
          {detection.score_breakdown.severity_reason}
        </p>
      )}
    </div>
  );
}

export function EvidenceTable({ events, onOpen }: { events: EventRecord[]; onOpen?: (id: string) => void }) {
  return (
    <div className="table-wrap">
      <table className="data">
        <caption className="sr-only">Evidence events</caption>
        <thead>
          <tr>
            <th scope="col">Time (UTC)</th>
            <th scope="col">Kind</th>
            <th scope="col">Actor</th>
            <th scope="col" className="hide-sm">
              Asset
            </th>
            <th scope="col">Source IP</th>
          </tr>
        </thead>
        <tbody>
          {events.map((ev) => (
            <tr key={ev.id} className={onOpen ? 'clickable' : undefined} onClick={() => onOpen?.(ev.id)}>
              <td className="num">
                {onOpen ? (
                  <button
                    className="row-link"
                    style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer' }}
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpen(ev.id);
                    }}
                  >
                    {formatTime(ev.event_time)}
                  </button>
                ) : (
                  formatTime(ev.event_time)
                )}
              </td>
              <td>
                <span className="tag mono">{ev.kind}</span>
              </td>
              <td>{ev.actor ?? '—'}</td>
              <td className="hide-sm">{ev.asset ?? '—'}</td>
              <td className="mono">{ev.ip ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Full explanation of one detection: what fired, why, how it was scored and the evidence. */
export function DetectionCard({
  detection,
  onOpenEvent,
  defaultOpen = false,
}: {
  detection: DetectionDetail;
  onOpenEvent?: (id: string) => void;
  defaultOpen?: boolean;
}) {
  return (
    <article className="det" aria-label={detection.title}>
      <div className="det-head">
        <SeverityBadge severity={detection.severity} />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h3>{detection.title}</h3>
          <p>{detection.description}</p>
          <div className="row" style={{ marginTop: 8 }}>
            <span className="tag mono">{detection.rule_id}</span>
            <span className="tag">{detection.rule_name}</span>
            <span className="faint" style={{ fontSize: 'var(--fs-xs)' }}>
              {formatDateTime(detection.window_start)} to {formatTime(detection.window_end)}
            </span>
            <DemoTag show={detection.is_demo} />
          </div>
        </div>
        <Score value={detection.score} />
      </div>
      <Measurements detection={detection} />
      <div className="det-grid">
        <div>
          <ScoreBreakdownList detection={detection} />
        </div>
        <div>
          <div className="section-title">Confidence</div>
          <p className="num" style={{ fontSize: 'var(--fs-sm)' }}>
            {Math.round(detection.confidence * 100)}%{' '}
            <span className="faint">rule-assigned confidence in this pattern, not a probability of compromise</span>
          </p>
          {detection.explanation.summary && (
            <p className="muted" style={{ fontSize: 'var(--fs-sm)', marginTop: 8 }}>
              {detection.explanation.summary}
            </p>
          )}
        </div>
      </div>
      <div className="det-foot">
        <details className="evidence" open={defaultOpen}>
          <summary>
            Evidence: {detection.evidence.length} event{detection.evidence.length === 1 ? '' : 's'}
          </summary>
          <div style={{ margin: '8px -16px -8px' }}>
            <EvidenceTable events={detection.evidence} onOpen={onOpenEvent} />
          </div>
        </details>
      </div>
    </article>
  );
}
