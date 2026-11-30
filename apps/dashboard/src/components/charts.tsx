import { Table2 } from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';
import {
  Area,
  Bar,
  BarChart,
  CartesianGrid,
  ComposedChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { SeriesPoint, Severity } from '../api/types';
import { formatDateTime, formatNumber, formatTick } from '../lib/format';

export const SEV_COLOR: Record<Severity, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
};
const STACK: Severity[] = ['low', 'medium', 'high', 'critical'];

/**
 * Wraps a chart with an accessible text alternative: a visually-hidden summary
 * plus a "Show data table" toggle that renders the exact plotted values.
 */
export function ChartFrame({
  summary,
  table,
  children,
  legend,
}: {
  summary: string;
  table: ReactNode;
  children: ReactNode;
  legend?: ReactNode;
}) {
  const [showTable, setShowTable] = useState(false);
  const regionId = useId();
  return (
    <div className="chart-frame">
      <p className="sr-only">{summary}</p>
      {showTable ? (
        <div className="table-wrap" id={regionId} style={{ maxHeight: 320, overflowY: 'auto' }}>
          {table}
        </div>
      ) : (
        <div aria-hidden>{children}</div>
      )}
      <div className="row" style={{ justifyContent: 'space-between', padding: '8px 16px 12px 16px' }}>
        <div className="chart-legend">{legend}</div>
        <button
          className="btn btn-ghost btn-sm"
          onClick={() => setShowTable((s) => !s)}
          aria-expanded={showTable}
          aria-controls={regionId}
        >
          <Table2 size={14} aria-hidden />
          {showTable ? 'Show chart' : 'Show data table'}
        </button>
      </div>
    </div>
  );
}

interface TooltipProps {
  active?: boolean;
  payload?: { payload: SeriesPoint }[];
}

function TraceTooltip({ active, payload }: TooltipProps) {
  const point = active ? payload?.[0]?.payload : undefined;
  if (!point) return null;
  const detections = point.critical + point.high + point.medium + point.low;
  return (
    <div className="chart-tooltip">
      <div className="tt-title">{formatDateTime(point.bucket_start)}</div>
      <div className="tt-row">
        <span className="legend-line" style={{ background: 'var(--live)' }} />
        <span>Events</span>
        <span>{formatNumber(point.events)}</span>
      </div>
      {detections === 0 ? (
        <div className="tt-row faint">No detections in this interval</div>
      ) : (
        (['critical', 'high', 'medium', 'low'] as Severity[])
          .filter((s) => point[s] > 0)
          .map((s) => (
            <div className="tt-row" key={s}>
              <span className="legend-swatch" style={{ background: SEV_COLOR[s] }} />
              <span style={{ textTransform: 'capitalize' }}>{s} detections</span>
              <span>{point[s]}</span>
            </div>
          ))
      )}
    </div>
  );
}

/**
 * The overview's signal trace: event volume as a filled line, with detections
 * stacked by severity on the same time axis so spikes and findings line up.
 */
export function SignalTrace({ series, bucketSeconds }: { series: SeriesPoint[]; bucketSeconds: number }) {
  const gradientId = useId().replace(/:/g, '');
  const totalEvents = series.reduce((n, p) => n + p.events, 0);
  const totalDetections = series.reduce((n, p) => n + p.critical + p.high + p.medium + p.low, 0);
  const peak = series.reduce<SeriesPoint | null>((best, p) => (!best || p.events > best.events ? p : best), null);
  const summary =
    `Event volume and detections over time. ${formatNumber(totalEvents)} events and ` +
    `${formatNumber(totalDetections)} detections in range` +
    (peak && peak.events > 0 ? `; busiest interval ${formatDateTime(peak.bucket_start)} with ${peak.events} events.` : '.');

  const table = (
    <table className="data">
      <caption className="sr-only">Events and detections per interval</caption>
      <thead>
        <tr>
          <th scope="col">Interval start (UTC)</th>
          <th scope="col" className="num">
            Events
          </th>
          <th scope="col" className="num">
            Critical
          </th>
          <th scope="col" className="num">
            High
          </th>
          <th scope="col" className="num">
            Medium
          </th>
          <th scope="col" className="num">
            Low
          </th>
        </tr>
      </thead>
      <tbody>
        {series
          .filter((p) => p.events + p.critical + p.high + p.medium + p.low > 0)
          .map((p) => (
            <tr key={p.bucket_start}>
              <td className="num">{formatDateTime(p.bucket_start)}</td>
              <td className="num">{formatNumber(p.events)}</td>
              <td className="num">{p.critical}</td>
              <td className="num">{p.high}</td>
              <td className="num">{p.medium}</td>
              <td className="num">{p.low}</td>
            </tr>
          ))}
      </tbody>
    </table>
  );

  const legend = (
    <>
      <span className="legend-item">
        <span className="legend-line" style={{ background: 'var(--live)' }} />
        Events
      </span>
      {(['critical', 'high', 'medium', 'low'] as Severity[]).map((s) => (
        <span className="legend-item" key={s} style={{ textTransform: 'capitalize' }}>
          <span className="legend-swatch" style={{ background: SEV_COLOR[s] }} />
          {s}
        </span>
      ))}
    </>
  );

  return (
    <ChartFrame summary={summary} table={table} legend={legend}>
      <div style={{ height: 260 }}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart accessibilityLayer={false} data={series} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barCategoryGap={1}>
            <defs>
              <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--live)" stopOpacity={0.28} />
                <stop offset="100%" stopColor="var(--live)" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} strokeDasharray="2 4" />
            <XAxis
              dataKey="bucket_start"
              tickFormatter={(v: string) => formatTick(v, bucketSeconds)}
              minTickGap={48}
              tickLine={false}
              axisLine={false}
            />
            <YAxis
              yAxisId="events"
              width={44}
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
              tickFormatter={(v: number) => formatNumber(v)}
            />
            <YAxis yAxisId="detections" orientation="right" width={28} allowDecimals={false} hide />
            <Tooltip content={<TraceTooltip />} cursor={{ fill: 'var(--surface-3)', opacity: 0.5 }} />
            {STACK.map((s) => (
              <Bar key={s} yAxisId="detections" dataKey={s} stackId="det" fill={SEV_COLOR[s]} maxBarSize={14} />
            ))}
            <Area
              yAxisId="events"
              type="monotone"
              dataKey="events"
              stroke="var(--live)"
              strokeWidth={1.6}
              fill={`url(#${gradientId})`}
              isAnimationActive={false}
              dot={false}
              activeDot={{ r: 3, fill: 'var(--live)', stroke: 'var(--bg)' }}
            />
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </ChartFrame>
  );
}

/** Horizontal bar chart of detections per rule. */
export function RuleBars({ data }: { data: { rule_id: string; rule_name: string; count: number }[] }) {
  const summary = `Detections by rule: ${data.map((d) => `${d.rule_id} ${d.rule_name} ${d.count}`).join('; ')}.`;
  const table = (
    <table className="data">
      <caption className="sr-only">Detections by rule</caption>
      <thead>
        <tr>
          <th scope="col">Rule</th>
          <th scope="col" className="num">
            Detections
          </th>
        </tr>
      </thead>
      <tbody>
        {data.map((d) => (
          <tr key={d.rule_id}>
            <td>
              <span className="mono">{d.rule_id}</span> {d.rule_name}
            </td>
            <td className="num">{d.count}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
  return (
    <ChartFrame summary={summary} table={table}>
      <div style={{ height: Math.max(120, data.length * 38 + 16) }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart accessibilityLayer={false} data={data} layout="vertical" margin={{ top: 8, right: 24, bottom: 0, left: 8 }}>
            <XAxis type="number" hide allowDecimals={false} />
            <YAxis
              type="category"
              dataKey="rule_name"
              width={150}
              tickLine={false}
              axisLine={false}
              tick={{ fontSize: 12 }}
            />
            <Tooltip
              cursor={{ fill: 'var(--surface-3)', opacity: 0.5 }}
              content={({ active, payload }) => {
                const d = active ? (payload?.[0]?.payload as (typeof data)[number] | undefined) : undefined;
                if (!d) return null;
                return (
                  <div className="chart-tooltip">
                    <div className="tt-title mono">{d.rule_id}</div>
                    <div className="tt-row">
                      <span>{d.rule_name}</span>
                      <span>{d.count}</span>
                    </div>
                  </div>
                );
              }}
            />
            <Bar
              dataKey="count"
              fill="var(--accent)"
              radius={[0, 3, 3, 0]}
              maxBarSize={18}
              label={{ position: 'right', fill: 'var(--text-2)', fontSize: 12 }}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </ChartFrame>
  );
}
