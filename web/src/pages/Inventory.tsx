// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, ApiError } from '../api';
import { useApi } from '../hooks';
import { LABELS, LabelBadge, Meter, fmt, day } from '../components';

export default function Inventory() {
  const { data, error, reload } = useApi<any>('/keys');
  const [label, setLabel] = useState('');
  const [q, setQ] = useState('');
  const [msg, setMsg] = useState('');
  const [starting, setStarting] = useState(false);
  const [showDeleted, setShowDeleted] = useState(false);
  // The latest scan, polled so the page can say how old the inventory is and reload when a scan ends.
  const scanState = useApi<any>('/scan', 30000);
  const running = !!scanState.data?.running;
  // What the last scan achieved. A PARTIAL / FAILED scan leaves the previous analysis on the keys it could
  // not re-analyse; the banner says why and the Evidence column says how old that evidence is.
  const result = running ? undefined : scanState.data?.result;
  const bad = !!result && result.status !== 'OK';
  const failedAccounts: any[] = bad ? (result.accounts ?? []).filter((a: any) => a.status !== 'OK') : [];
  const staleAccounts = new Set(failedAccounts.map((a: any) => a.account_id));
  const isStale = (k: any) => bad && k.analysed_at && (staleAccounts.has(k.account_id) || !result.accounts?.length)
    && (!result.started_at || k.analysed_at < result.started_at);
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running) reload();
    wasRunning.current = running;
  }, [running]);
  const all: any[] = data?.keys ?? [];
  // Keys IAM no longer lists keep their last evidence, but they are not "in scope": they are left out of the
  // counts and hidden unless asked for.
  const keys = useMemo(() => all.filter((k) => k.present !== false), [all]);
  const deleted = useMemo(() => all.filter((k) => k.present === false), [all]);
  const asOf = useMemo(() => all.reduce((m: string, k: any) => (k.collected_at && k.collected_at > m ? k.collected_at : m), ''), [all]);
  const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '');
  const counts = useMemo(() => keys.reduce((a: any, k) => ({ ...a, [k.label ?? 'NONE']: (a[k.label ?? 'NONE'] ?? 0) + 1 }), {}), [keys]);
  const rows = (showDeleted ? [...keys, ...deleted] : keys).filter((k) => (!label || k.label === label) &&
    (!q || `${k.key_id} ${k.user_name} ${k.account_id} ${k.owner ?? ''}`.toLowerCase().includes(q.toLowerCase())));

  const scan = async () => {
    setStarting(true);
    // Both messages show the start time in the browser's local time zone.
    const at = (iso?: string) => (iso ? new Date(iso) : new Date()).toLocaleTimeString();
    try {
      const r = await api<{ started_at?: string }>('POST', '/scan');
      setMsg(`Scan started at ${at(r?.started_at)}. It usually takes a few minutes; this page reloads when it finishes.`);
      scanState.reload();
    } catch (e: any) {
      setMsg(e instanceof ApiError && e.status === 409 && e.data?.started_at
        ? `A scan is already running (started at ${at(e.data.started_at)}). This page reloads when it finishes.`
        : e.message);
    }
    finally { setStarting(false); }
  };

  return (
    <>
      <div className="page-h">
        <h2>IAM user access keys</h2>
        <div><button onClick={scan} disabled={starting}>{starting ? 'Starting...' : 'Run scan'}</button> <button className="secondary" onClick={reload}>Refresh</button></div>
      </div>
      <p className="muted">
        {running ? `A scan is running (started ${when(scanState.data?.started_at)}). ` : scanState.data?.stopped_at
          ? (bad ? `Last scan ended ${when(scanState.data.stopped_at)} without analysing every account (see below). `
            : `Last scan ${scanState.data.status === 'SUCCEEDED' ? 'finished' : `ended ${String(scanState.data.status).toLowerCase()}`} ${when(scanState.data.stopped_at)}. `)
          : ''}
        {asOf && `Keys as collected ${when(asOf)}. `}New keys appear only after a scan.
      </p>
      {bad && (
        <div className={`note scan-${String(result.status).toLowerCase()}`} role="alert">
          <b>{result.status === 'PARTIAL' ? 'Last scan was only partly completed' : 'Last scan did not complete'}</b>
          {' '}({when(result.finished_at ?? scanState.data?.stopped_at)}). {failedAccounts.length > 0 ? (result.headline ?? `${failedAccounts.length} account(s) not fully scanned.`) : result.summary}
          {failedAccounts.length > 0 && (
            <ul>{failedAccounts.map((a: any) => (
              <li key={a.account_id}><b>{a.account_id}</b>: {a.reason}
                {a.keys_not_analysed ? ` ${a.keys_not_analysed} key(s) not re-analysed.` : ''}</li>
            ))}</ul>
          )}
          <span className="muted">Keys that were not re-analysed keep the evidence of their last good scan; its date is shown in the Evidence column.</span>
        </div>
      )}
      {msg && <p className="note">{msg}</p>}
      {error && <p className="error">{error}</p>}
      <div className="tiles">
        {Object.entries(LABELS).map(([k, v]) => (
          <button key={k} className={`tile ${label === k ? 'sel' : ''}`} onClick={() => setLabel(label === k ? '' : k)}>
            <b>{counts[k] ?? 0}</b><span className={`badge ${v.cls}`}>{v.text}</span>
          </button>
        ))}
        <div className="tile static"><b>{keys.length}</b><span className="muted">keys in scope</span></div>
      </div>
      <div className="filters">
        <input className="search" placeholder="Filter by key, user, account, owner" value={q} onChange={(e) => setQ(e.target.value)} />
        {deleted.length > 0 && (
          <label className="muted"><input type="checkbox" checked={showDeleted} onChange={(e) => setShowDeleted(e.target.checked)} />
            {' '}Show {deleted.length} deleted key{deleted.length === 1 ? '' : 's'} (not counted above)</label>
        )}
      </div>
      <table className="grid">
        <thead><tr><th>Key</th><th>IAM user</th><th>Account</th><th>Status</th><th>Age</th><th>IAM last used</th>
          <th>Evidence</th><th>Completeness</th><th>Likely workload</th><th>Owner</th><th>Recommended path</th></tr></thead>
        <tbody>
          {rows.map((k) => (
            <tr key={k.key_id} className={k.present === false ? 'deleted' : undefined}>
              <td><Link to={`/keys/${k.key_id}`}>{k.key_id_masked}</Link>{k.flags?.quarantined && <span className="badge b-red">quarantined</span>}{k.flags?.is_root && <span className="badge b-red">root</span>}</td>
              <td>{k.user_name}</td><td>{k.account_id}</td>
              <td>{k.present === false
                ? <><span className="badge b-grey">Deleted</span>{k.removed_at && <span className="muted"> {day(k.removed_at)}</span>}</>
                : k.status}</td><td>{fmt(k.age_days)} d</td>
              <td>{k.never_used ? <span className="muted">never</span> : day(k.last_used?.date)}</td>
              <td><LabelBadge label={k.label} />{isStale(k) && <span className="muted stale" title="Not re-analysed by the last scan"> from {day(k.analysed_at)}</span>}</td>
              <td><Meter value={k.evidence_completeness} /></td>
              <td>{k.workload_class ?? <span className="muted">unknown</span>}</td>
              <td>{k.owner ?? <span className="muted">unknown</span>}</td>
              <td><code>{k.recommended_path ?? '-'}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
