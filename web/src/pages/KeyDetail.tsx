// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { api } from '../api';
import { useApi } from '../hooks';
import { Conf, Json, KV, LabelBadge, Meter, Section, Table, Timeline, day, fmt } from '../components';

const QUICK_QUESTIONS = [
  'What is known versus inferred about this key?',
  'Which workload most likely uses this key, and how confident is that?',
  'What evidence is missing before this key could be retired?',
  'Could anything outside the primary workload depend on this key?',
];

export default function KeyDetail({ me }: { me: any }) {
  const { keyId } = useParams();
  const { data, error, reload } = useApi<any>(`/keys/${keyId}`);
  const scanState = useApi<any>('/scan');
  const [win, setWin] = useState('90');
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p>Loading...</p>;
  const p = data.profile, rec = data.recommendation ?? {}, usage = data.usage ?? {}, corr = data.correlation ?? {}, cov = data.coverage ?? {};
  const w = usage.windows?.[win] ?? {};
  const isOp = me?.groups?.includes('access-key-migration-operators');
  // Did the last scan re-analyse this key's account?
  const result = scanState.data?.running ? undefined : scanState.data?.result;
  const acct = result && result.status !== 'OK'
    ? (result.accounts ?? []).find((a: any) => a.account_id === p.account_id && a.status !== 'OK') ?? (result.accounts?.length ? undefined : result)
    : undefined;
  const stale = !!acct && !!p.analysed_at && (!result.started_at || p.analysed_at < result.started_at);

  return (
    <>
      <div className="page-h">
        <div>
          <h2>{p.key_id_masked} <LabelBadge label={rec.label} /></h2>
          <p className="muted">IAM user <b>{p.user_name}</b> in {p.account_id} | {p.present === false ? 'Deleted' : p.status} | {fmt(p.age_days)} days old |
            created {day(p.created_at)} {p.flags?.second_key_present && <span className="badge b-amber">user has 2 keys</span>}
            {p.flags?.quarantined && <span className="badge b-red">AWS quarantine policy attached</span>}</p>
        </div>
        <Meter value={rec.evidence_completeness} />
      </div>
      {stale && (
        <p className="note scan-partial">The last scan did not re-analyse this key: {acct.reason ?? acct.summary} The evidence below is
          from the analysis on {new Date(p.analysed_at).toLocaleString()}.</p>
      )}
      {!stale && p.analysed_at && <p className="muted">Evidence from the analysis on {new Date(p.analysed_at).toLocaleString()}.</p>}
      {p.present === false && (
        <p className="note deleted-note">This key no longer exists in IAM: {p.removed_at ? `a scan on ${day(p.removed_at)} did not find it` : 'a later scan did not find it'}.
          The evidence below is from the last scan that saw it, and the key is not counted in the inventory.</p>
      )}

      <div className="cols">
        <Section title="Recommendation">
          <KV rows={[
            ['Path', <code>{rec.recommended_path}</code>],
            ['Target pattern', rec.target_pattern],
            ['Automation', rec.automation_supported ? 'Supported (approval-gated)' : 'Guided plan only'],
            ['Likely workload', <>{rec.workload?.class ?? 'unknown'} <Conf c={rec.workload?.confidence} /></>],
          ]} />
          <h4>Next steps</h4><ol>{(rec.next_steps ?? []).map((s: string) => <li key={s}>{s}</li>)}</ol>
          <h4>Why</h4><ul>{(rec.reasons ?? []).map((s: string) => <li key={s}>{s}</li>)}</ul>
          {(rec.caveats ?? []).length > 0 && <><h4>Caveats</h4><ul className="caveats">{rec.caveats.map((s: string) => <li key={s}>{s}</li>)}</ul></>}
        </Section>
        <AskAgent keyId={p.key_id} />
      </div>

      <Section title="Observed usage (CloudTrail)" right={
        <div className="tabs">{Object.keys(usage.windows ?? {}).map((k) => <button key={k} className={k === win ? 'sel' : ''} onClick={() => setWin(k)}>{k} days</button>)}</div>}>
        <p className="muted">Window {day(w.window_start)} to {day(w.window_end)} | logs available for {cov.covered_days ?? '?'} days |
          management events: {cov.management_events ?? '?'} | data events: {(cov.data_events ?? []).join(', ') || 'none'}</p>
        <div className="stats">
          <div><b>{fmt(w.event_count)}</b><span>matching events</span></div>
          <div><b>{fmt(w.active_days)}</b><span>active days</span></div>
          <div><b>{fmt(w.error_count)}</b><span>errors</span></div>
          <div><b>{day(w.last_seen)}</b><span>last observed</span></div>
          <div><b>{fmt(w.distinct_callers)}</b><span>caller fingerprints</span></div>
          <div><b>{usage.periodicity?.pattern ?? '-'}</b><span>pattern ({usage.periodicity?.window_days ?? usage.max_window} d)</span></div>
        </div>
        <Timeline points={usage.timeline ?? []} days={Number(win) || usage.max_window || 180} end={w.window_end} />
        <div className="cols">
          <div><h4>Services / actions</h4>
            <Table rows={w.actions} cols={[['Service', (r) => r.service], ['Action', (r) => r.action], ['Events', (r) => fmt(r.count)]]} /></div>
          <div><h4>Regions</h4>
            <Table rows={w.regions} cols={[['Region', (r) => r.region], ['Events', (r) => fmt(r.count)]]} />
            <h4>Callers (source IP + user agent)</h4>
            <Table rows={w.callers} cols={[['Source', (r) => r.source_ip], ['Tool', (r) => r.ua?.tool], ['exec-env', (r) => r.ua?.exec_env ?? '-'],
              ['VPC endpoint', (r) => r.vpc_endpoint_id ?? '-'], ['CLI commands', (r) => (r.commands ?? []).join(', ') || '-'],
              ['Events', (r) => fmt(r.count)], ['Last seen', (r) => day(r.last_seen)]]} /></div>
        </div>
      </Section>

      <div className="cols">
        <Section title="Likely dependencies and owner">
          <KV rows={[['Owner', <>{corr.owner?.value ?? 'unknown'} <Conf c={corr.owner?.confidence} /> <span className="muted">{corr.owner?.source}</span></>],
            ['Multiple consumers suspected', corr.multiple_consumers_suspected ? <span className="badge b-amber">yes</span> : 'no']]} />
          {(corr.candidates ?? []).map((c: any) => (
            <div key={c.key} className="cand">
              <div><b>{c.workload_class ?? 'workload'}</b> <code>{c.resource_arn ?? c.key}</code> <Conf c={c.confidence} /> <span className="muted">score {c.score}</span></div>
              <ul>{(c.signals ?? []).map((s: any, i: number) => <li key={i}><code>{s.type}</code> {s.detail}</li>)}</ul>
            </div>
          ))}
          {corr.unattributed_callers?.length > 0 && <>
            <h4>Callers not explained by any workload</h4>
            <Table rows={corr.unattributed_callers} cols={[['Source', (r) => r.source_ip],
              ['What the address is', (r) => r.source_type === 'NAT_GATEWAY'
                ? <span>NAT gateway <code>{r.nat_gateway_id}</code> in <code>{r.vpc_id}</code>{(r.workloads_behind ?? []).length > 0
                  && <> - workloads without a public address there: {(r.workloads_behind ?? []).map((a: string) => <div key={a}><code>{a}</code></div>)}</>}</span>
                : <span className="muted">{(r.source_type ?? '').replace(/_/g, ' ').toLowerCase()}</span>],
              ['User agent', (r) => <code>{(r.user_agent ?? '').slice(0, 70)}</code>], ['Events', (r) => fmt(r.count)]]} />
            {corr.unattributed_callers.some((r: any) => r.source_type === 'NAT_GATEWAY') && <p className="muted">Calls through a NAT gateway show the gateway's address, not the workload's. If one of the workloads listed uses this key, confirm it on the plan page with <b>These calls are from this workload</b>.</p>}
          </>}
          {corr.plaintext_findings?.length > 0 && <p className="error">Plaintext credential material suspected in: {corr.plaintext_findings.map((f: any) => f.location).join(', ')}</p>}
          {isOp && <OwnerForm keyId={p.key_id} onDone={reload} />}
        </Section>
        <Section title="STS sessions minted by this key">
          <Table rows={data.sts?.chains} empty="No AssumeRole / GetSessionToken / GetFederationToken calls observed."
            cols={[['API', (r) => r.issuing_api], ['Role', (r) => <code>{r.role_arn ?? '(session token)'}</code>], ['Sessions', (r) => fmt(r.sessions_issued)],
              ['Downstream events', (r) => fmt(r.downstream_events)], ['Link', (r) => <code>{r.link}</code>]]} />
          <p className="muted">Downstream activity is attributed only when the issued session key ID appears in later events.</p>
          <h4>Permission context</h4>
          <KV rows={[['Attached', (p.policies?.attached ?? []).map((a: string) => a.split('/').pop()).join(', ')], ['Inline', (p.policies?.inline ?? []).join(', ')],
            ['Groups', (p.policies?.groups ?? []).join(', ')], ['Boundary', p.policies?.permissions_boundary],
            ['Access Analyzer', p.access_analyzer?.unused_finding ? `Unused-key finding (last accessed ${day(p.access_analyzer.unused_finding.last_accessed)})` :
              p.access_analyzer?.available ? 'No unused-key finding' : p.access_analyzer?.error
                ? `Could not read the analyzer (${p.access_analyzer.error}): check the discovery role` : 'No unused-access analyzer']]} />
        </Section>
      </div>

      <div className="cols">
        <Section title="Telemetry coverage and gaps">
          <ul className="gaps">{[...(rec.key_gaps ?? []), ...(cov.gaps ?? [])].map((g: any) => <li key={g.code} className={`sev-${g.severity}`}><b>{g.severity}</b> {g.message}</li>)}</ul>
          {!cov.gaps?.length && !rec.key_gaps?.length && <p className="muted">No coverage gaps detected.</p>}
        </Section>
        <Remediate data={data} me={me} onDone={reload} />
      </div>
    </>
  );
}

function AskAgent({ keyId }: { keyId: string }) {
  const [q, setQ] = useState('');
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState<{ q: string; a: any }[]>([]);
  const ask = async (question: string) => {
    setBusy(true);
    try {
      // Only real answers go back as history; errors and empty answers are left out
      const past = history.filter((h) => !h.a.error && typeof h.a.answer === 'string' && h.a.answer.trim())
        .map((h) => ({ q: h.q, a: h.a.answer }));
      const a = await api('POST', `/keys/${keyId}/ask`, { question, history: past });
      setHistory([...history, { q: question, a }]);
      setQ('');
    } catch (e: any) {
      setHistory([...history, { q: question, a: { answer: `Error: ${e.message}`, error: true, observed: [], inferred: [], unknowns: [] } }]);
    } finally { setBusy(false); }
  };
  return (
    <Section title="Ask the agent" right={<span className="muted">Explains evidence only - cannot change anything</span>}>
      <div className="chips">{QUICK_QUESTIONS.map((x) => <button key={x} className="chip" disabled={busy} onClick={() => ask(x)}>{x}</button>)}</div>
      <div className="chat">
        {history.map((h, i) => (
          <div key={i} className="turn">
            <div className="q">{h.q}</div>
            <div className="a">
              <p>{h.a.answer || <span className="muted">No answer returned.</span>} {h.a.error ? <span className="badge b-red">not answered</span>
                : h.a.fallback ? <span className="badge b-grey">deterministic summary</span>
                : h.a.answer ? <span className="badge b-blue" title="Numbers, evidence references and wording were checked by code. The text itself is generated: confirm it against the evidence before acting.">numbers and references checked</span> : null}</p>
              {h.a.fallback && h.a.fallback_reason && <p className="muted">Shown instead of an AI answer: {h.a.fallback_reason}</p>}
              {h.a.observed?.length > 0 && <><h5>Observed</h5><ul>{h.a.observed.map((o: any, j: number) => <li key={j}>{o.statement} <span className="refs">{(o.evidence_refs ?? []).join(', ')}</span></li>)}</ul></>}
              {h.a.inferred?.length > 0 && <><h5>Inferred</h5><ul>{h.a.inferred.map((o: any, j: number) => <li key={j}>{o.statement} <Conf c={o.confidence} /></li>)}</ul></>}
              {h.a.unknowns?.length > 0 && <><h5>Unknown</h5><ul>{h.a.unknowns.map((o: string, j: number) => <li key={j}>{o}</li>)}</ul></>}
            </div>
          </div>
        ))}
      </div>
      <form onSubmit={(e) => { e.preventDefault(); if (q.trim()) ask(q); }} className="ask">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ask about this key's evidence" disabled={busy} />
        <button disabled={busy || !q.trim()}>{busy ? 'Thinking...' : 'Ask'}</button>
      </form>
    </Section>
  );
}

function OwnerForm({ keyId, onDone }: { keyId: string; onDone: () => void }) {
  const [owner, setOwner] = useState('');
  const [arn, setArn] = useState('');
  const [cls, setCls] = useState('');
  const [msg, setMsg] = useState('');
  const save = async () => {
    try { const r = await api<{ note?: string }>('POST', `/keys/${keyId}/owner`, { owner, workload_arn: arn || undefined, workload_class: cls || undefined }); setMsg(r?.note ?? 'Saved; applied on next analysis run.'); onDone(); }
    catch (e: any) { setMsg(e.message); }
  };
  return (
    <details className="form"><summary>Confirm owner / workload</summary>
      <input placeholder="Owner (team or email)" value={owner} onChange={(e) => setOwner(e.target.value)} />
      <input placeholder="Workload ARN (optional)" value={arn} onChange={(e) => setArn(e.target.value)} />
      <select value={cls} onChange={(e) => setCls(e.target.value)}>
        <option value="">Workload class</option>{['ECS_FARGATE', 'ECS_EC2', 'LAMBDA', 'EC2', 'EKS', 'EXTERNAL'].map((c) => <option key={c}>{c}</option>)}
      </select>
      <button onClick={save}>Save confirmation</button> <span className="muted">{msg}</span>
    </details>
  );
}

function Remediate({ data, me, onDone }: { data: any; me: any; onDone: () => void }) {
  const nav = useNavigate();
  const p = data.profile, rec = data.recommendation ?? {};
  const isOp = me?.groups?.includes('access-key-migration-operators');
  const [alarms, setAlarms] = useState('');
  const [healthFn, setHealthFn] = useState('');
  const [arn, setArn] = useState(rec.workload?.resource_arn ?? '');
  const [msg, setMsg] = useState('');
  const [rot, setRot] = useState({ secret_arn: '', interval_days: 90, consumer_type: 'ECS_SERVICE', region: '', cluster: '', service: '', resource_arn: '', exec_env_prefix: '', observation_days: '', require_approval_each_run: true });
  const isApprover = me?.groups?.includes('access-key-migration-approvers');
  const pol = data.rotation_policy;
  const polPath = pol ? `/rotation-policies/${pol.account_id}/${encodeURIComponent(pol.user_name)}` : '';
  // The first request after a quiet spell can take up to 30 s (cold Lambda); show that the click was taken.
  const [busy, setBusy] = useState('');
  const rotAction = async (method: string, suffix: string, done: string, ask?: string) => {
    if (busy || (ask && !confirm(ask))) return;
    setBusy('Working... the first request after a quiet spell can take up to 30 seconds.'); setMsg('');
    try { const r: any = await api(method, polPath + suffix); setMsg(done + (r?.next ? ` ${r.next}` : '')); onDone(); }
    catch (e: any) { setMsg(e.message); }
    finally { setBusy(''); }
  };
  const cur = pol?.current_run;
  const plan = async () => {
    try {
      const r = await api('POST', '/plans', { key_id: p.key_id, target: { resource_arn: arn, workload_class: rec.workload?.class, health_alarms: alarms.split(',').map((s) => s.trim()).filter(Boolean), health_check_lambda_arn: healthFn.trim() || undefined } });
      nav(`/plans/${r.plan_id}`);
    } catch (e: any) { setMsg(e.message); }
  };
  const createRotation = async () => {
    const consumer: any = { type: rot.consumer_type, region: rot.region, match_rules: [rot.exec_env_prefix ? { exec_env_prefix: rot.exec_env_prefix } : { user_agent_contains: ['exec-env/'] }] };
    if (rot.consumer_type === 'ECS_SERVICE') Object.assign(consumer, { cluster: rot.cluster, service: rot.service });
    else consumer.resource_arn = rot.resource_arn;
    try {
      const r: any = await api('POST', '/rotation-policies', { key_id: p.key_id, secret_arn: rot.secret_arn, interval_days: Number(rot.interval_days), consumers: [consumer],
        require_approval_each_run: rot.require_approval_each_run, ...(rot.observation_days ? { observation_days: Number(rot.observation_days) } : {}) });
      // The API says how many approvers are needed (two when the approval before each run is skipped).
      setMsg(`Rotation policy created. ${r?.next ?? 'An approver (not you) must approve it on this page or the Approvals page.'}`); onDone();
    }
    catch (e: any) { setMsg(e.message); }
  };
  return (
    <Section title="Remediate" right={!me?.enable_writes ? <span className="badge b-green">Write actions disabled</span> : undefined}>
      {data.plans?.length > 0 && <Table rows={data.plans} cols={[['Plan', (r) => <a href={`/plans/${r.plan_id}`} onClick={(e) => { e.preventDefault(); nav(`/plans/${r.plan_id}`); }}>{r.plan_id}</a>], ['Pattern', (r) => r.pattern], ['Status', (r) => r.status], ['Created', (r) => day(r.created_at)]]} />}
      {p.present === false ? <p className="muted">The key no longer exists, so there is nothing to migrate or rotate.</p> : (isOp || isApprover) ? <>
        {isOp && <>
        <h4>Path A - migrate to an IAM role (preferred)</h4>
        <input placeholder="Workload ARN (Lambda function, ECS service, EC2 instance or EKS cluster)" value={arn} onChange={(e) => setArn(e.target.value)} />
        <input placeholder="CloudWatch alarm names for validation (comma separated)" value={alarms} onChange={(e) => setAlarms(e.target.value)} />
        <input placeholder="Health-check Lambda ARN (optional; function name must start with access-key-migration-health-)" value={healthFn} onChange={(e) => setHealthFn(e.target.value)} />
        <button onClick={plan} disabled={!arn}>Generate migration plan</button>
        <p className="muted">Plan generation is read-only. Execution needs write mode plus approvals at every production step.</p>
        </>}
        <h4>Path B - managed recurring rotation (fallback)</h4>
        {pol?.status && pol.status !== 'DISABLED' ? <>
          <KV rows={[['Status', pol.status], ['Interval', `${pol.interval_days} days`], ['Observation', `${pol.observation_days} days`],
            ['Approval before each run', pol.require_approval_each_run !== false ? 'Yes' : (pol.status === 'ACTIVE' && (pol.policy_approvals ?? []).length < 2) ? 'Yes (skipping it needs two approvers of the policy; create the policy again to opt out)' : `Skipped for scheduled runs once 2 approved runs have succeeded (now ${pol.approved_successful_runs ?? 0}); runs started by hand always wait`],
            ['Created by', pol.created_by], ['Approved by', pol.approved_by ?? ((pol.policy_approvals ?? []).map((a: any) => a.by).join(', ') || '-')],
            ...(pol.status === 'PENDING_APPROVAL' ? [['Approvals', `${(pol.policy_approvals ?? []).length} of ${pol.approvals_required ?? 1}`] as [string, string]] : []),
            ['Next scheduled run', pol.next_scheduled_run ? day(pol.next_scheduled_run) : '-'],
            ['Current run', cur ? `${cur.step} (started ${day(cur.started_at)}, ${cur.trigger === 'manual' ? `by ${cur.requested_by}` : 'by the schedule'})` : 'none'],
            ['Last run', pol.last_run ? `${pol.last_run.outcome} ${day(pol.last_run.at)}${pol.last_run.trigger ? ` (${pol.last_run.trigger})` : ''}${pol.last_run.error ? ` - ${pol.last_run.error}` : ''}` : 'never'],
            ...(pol.last_refused ? [['Last refused run', `${day(pol.last_refused.at)} (${pol.last_refused.trigger || 'schedule'}) - ${pol.last_refused.reason}`] as [string, string]] : [])]} />
          <div className="row">
            {pol.status === 'PENDING_APPROVAL' && (isApprover
              ? <button onClick={() => rotAction('POST', '/approve', 'Approval recorded.', `Approve rotation every ${pol.interval_days} days for ${pol.user_name}? Access Key Migration Assistant will create new keys, write them to the secret and delete the old key after observation.`)}>Approve rotation policy</button>
              : <span className="muted">Waiting for an approver (someone other than {pol.created_by}).</span>)}
            {pol.status === 'ACTIVE' && isOp && <button disabled={!!busy || !!cur || !me?.enable_writes} title={!me?.enable_writes ? 'Write actions are disabled in this deployment' : cur ? 'A run is already in progress' : ''} onClick={() => rotAction('POST', '/run', 'Rotation run started. It waits for an approval on the Approvals page.', 'Start a rotation run now?')}>Run rotation now</button>}
            <button className="danger" disabled={!!busy} onClick={() => rotAction('DELETE', '', 'Rotation disabled: no further runs are scheduled.', 'Disable this rotation policy? No further runs start. A run already in progress carries on; use Stop on its execution to end it.')}>Disable rotation</button>
          </div>
        </> : isOp ? <>
          <input placeholder="Secrets Manager secret ARN (tagged access-key-migration:managed=true)" value={rot.secret_arn} onChange={(e) => setRot({ ...rot, secret_arn: e.target.value })} />
          <div className="row">
            <input type="number" min={1} max={365} value={rot.interval_days} onChange={(e) => setRot({ ...rot, interval_days: Number(e.target.value) })} />
            <select value={rot.consumer_type} onChange={(e) => setRot({ ...rot, consumer_type: e.target.value })}><option>ECS_SERVICE</option><option>LAMBDA_FUNCTION</option></select>
            <input placeholder="Region" value={rot.region} onChange={(e) => setRot({ ...rot, region: e.target.value })} />
          </div>
          {rot.consumer_type === 'ECS_SERVICE' ? <div className="row">
            <input placeholder="Cluster" value={rot.cluster} onChange={(e) => setRot({ ...rot, cluster: e.target.value })} />
            <input placeholder="Service" value={rot.service} onChange={(e) => setRot({ ...rot, service: e.target.value })} /></div> :
            <input placeholder="Lambda function ARN" value={rot.resource_arn} onChange={(e) => setRot({ ...rot, resource_arn: e.target.value })} />}
          <input placeholder="Caller match: exec-env prefix (e.g. AWS_ECS_FARGATE)" value={rot.exec_env_prefix} onChange={(e) => setRot({ ...rot, exec_env_prefix: e.target.value })} />
          <input placeholder="Observation days before the old key is deleted (default: the deployment's window)" value={rot.observation_days} onChange={(e) => setRot({ ...rot, observation_days: e.target.value })} />
          <label className="muted"><input type="checkbox" checked={rot.require_approval_each_run} onChange={(e) => setRot({ ...rot, require_approval_each_run: e.target.checked })} /> Require an approval before each run (if unticked: two approvers must approve the policy, the first two scheduled runs still wait for an approval, a rolled-back run turns it back on, and runs started by hand always wait)</label>
          <button onClick={createRotation} disabled={!rot.secret_arn}>Create rotation policy</button>
        </> : <p className="muted">Only operators can create rotation policies.</p>}
      </> : <p className="muted">Operators can generate plans and rotation policies.</p>}
      {busy && <p className="muted">{busy}</p>}
      {msg && <p className="note">{msg}</p>}
    </Section>
  );
}
