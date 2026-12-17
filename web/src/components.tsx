// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import React from 'react';

export const LABELS: Record<string, { text: string; cls: string }> = {
  ACTIVE_DEPENDENCY_OBSERVED: { text: 'Active dependency observed', cls: 'b-red' },
  LIKELY_DEPENDENCY_OWNER_CONFIRMATION_NEEDED: { text: 'Likely dependency - owner confirmation needed', cls: 'b-amber' },
  LOW_OBSERVED_ACTIVITY_RISK: { text: 'Low observed activity risk', cls: 'b-green' },
  INSUFFICIENT_TELEMETRY: { text: 'Insufficient telemetry', cls: 'b-grey' },
};

export function LabelBadge({ label }: { label?: string }) {
  if (!label) return <span className="badge b-grey">Not analysed</span>;
  const l = LABELS[label] ?? { text: label, cls: 'b-grey' };
  return <span className={`badge ${l.cls}`}>{l.text}</span>;
}

export function Conf({ c }: { c?: string }) {
  const cls = c === 'HIGH' ? 'b-blue' : c === 'MEDIUM' ? 'b-amber' : 'b-grey';
  return <span className={`badge ${cls}`}>{c ?? 'UNKNOWN'}</span>;
}

export function Section({ title, children, right }: { title: string; children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <section className="card">
      <div className="card-h"><h3>{title}</h3>{right}</div>
      {children}
    </section>
  );
}

export function KV({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <table className="kv"><tbody>
      {rows.map(([k, v]) => <tr key={k}><th>{k}</th><td>{v ?? <span className="muted">-</span>}</td></tr>)}
    </tbody></table>
  );
}

export function Meter({ value }: { value?: number }) {
  const v = Math.max(0, Math.min(100, value ?? 0));
  const color = v >= 75 ? 'var(--green)' : v >= 50 ? 'var(--amber)' : 'var(--red)';
  return (
    <span className="meter" title={`Evidence completeness ${v}/100`}>
      <span className="track"><span className="fill" style={{ width: `${v}%`, background: color }} /></span> <b>{v}</b>/100
    </span>
  );
}

export function Gates({ gates }: { gates?: any[] }) {
  if (!gates?.length) return <p className="muted">No gates evaluated yet.</p>;
  return (
    <ul className="gates">
      {gates.map((g) => (
        <li key={g.name} className={g.passed ? 'ok' : g.blocking === false ? 'warn' : 'fail'}>
          <b>{g.passed ? 'PASS' : g.blocking === false ? 'INFO' : 'BLOCK'}</b> {g.name} <span className="muted">- {g.detail}</span>
        </li>
      ))}
    </ul>
  );
}

export function Json({ value, max = 480 }: { value: unknown; max?: number }) {
  return <pre className="json" style={{ maxHeight: max }}>{JSON.stringify(value, null, 2)}</pre>;
}

/** Daily bars for the `days` calendar days ending on `end` (the window end from the analysis; defaults to now). */
export function Timeline({ points, days, end: endIso }: { points: { day: string; events: number; errors: number }[]; days: number; end?: string }) {
  const parsed = endIso ? new Date(endIso) : null;
  const end = parsed && !Number.isNaN(parsed.getTime()) ? parsed : new Date();
  const map = new Map(points.map((p) => [p.day, p]));
  const series = Array.from({ length: days }, (_, i) => {
    const d = new Date(end.getTime() - (days - 1 - i) * 86400000).toISOString().slice(0, 10);
    return { day: d, events: map.get(d)?.events ?? 0, errors: map.get(d)?.errors ?? 0 };
  });
  const max = Math.max(1, ...series.map((s) => s.events));
  const W = 900, H = 120, bw = W / days;
  return (
    <svg viewBox={`0 0 ${W} ${H + 18}`} className="timeline" role="img" aria-label="Daily matching CloudTrail events">
      {series.map((s, i) => {
        const h = (s.events / max) * H;
        return (
          <g key={s.day}>
            <rect x={i * bw + 0.5} y={H - h} width={Math.max(1, bw - 1)} height={h} fill={s.events ? 'var(--accent)' : 'transparent'}>
              <title>{`${s.day}: ${s.events} events, ${s.errors} errors`}</title>
            </rect>
            {s.errors > 0 && <rect x={i * bw + 0.5} y={H - 3} width={Math.max(1, bw - 1)} height={3} fill="var(--red)" />}
          </g>
        );
      })}
      <line x1="0" x2={W} y1={H} y2={H} stroke="var(--line)" />
      <text x="0" y={H + 14} className="axis">{series[0]?.day}</text>
      <text x={W} y={H + 14} textAnchor="end" className="axis">{series[series.length - 1]?.day}</text>
    </svg>
  );
}

export function Table({ cols, rows, empty = 'None' }: { cols: [string, (r: any) => React.ReactNode][]; rows?: any[]; empty?: string }) {
  if (!rows?.length) return <p className="muted">{empty}</p>;
  return (
    <table className="grid">
      <thead><tr>{cols.map(([h]) => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{cols.map(([h, f]) => <td key={h}>{f(r)}</td>)}</tr>)}</tbody>
    </table>
  );
}

export const fmt = (n?: number | null) => (n === undefined || n === null ? '-' : n.toLocaleString());
export const day = (s?: string | null) => (s ? s.slice(0, 10) : '-');
