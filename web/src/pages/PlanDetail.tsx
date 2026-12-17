// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { api } from '../api';
import { useApi } from '../hooks';
import { Gates, Json, KV, Section, Table, day } from '../components';

// Plan statuses in which a run may change the key (akm_common.labels.ACTIVE_PLAN_STATUSES).
const ACTIVE = ['EXECUTION_STARTING', 'EXECUTION_STARTED', 'EXECUTING', 'OBSERVING'];

export default function PlanDetail({ me }: { me: any }) {
  const { planId } = useParams();
  const { data, error, reload } = useApi<any>(`/plans/${planId}`, 10000);
  const [policy, setPolicy] = useState('');
  const [msg, setMsg] = useState('');
  const [noPassRole, setNoPassRole] = useState(false);
  const [picked, setPicked] = useState<Record<number, boolean>>({});
  const plan = data?.plan;
  useEffect(() => { if (plan?.policy_document && !policy) setPolicy(JSON.stringify(plan.policy_document, null, 2)); }, [plan]);
  if (error && !plan) return <div><h2>Plan {planId}</h2><p className="muted">Generating the plan (IAM Access Analyzer policy generation can take a few minutes)...</p></div>;
  if (!plan) return <p>Loading...</p>;
  const isOp = me?.groups?.includes('access-key-migration-operators');
  const blocking = (plan.gates ?? []).filter((g: any) => !g.passed && g.blocking !== false);
  const passRoleGate = (plan.gates ?? []).find((g: any) => g.name === 'PASSROLE_COVERED');
  const canStop = (isOp || me?.groups?.includes('access-key-migration-approvers')) && ACTIVE.includes(plan.status);
  const callersGate = plan.status === 'BLOCKED' ? (plan.blocked_gates ?? []).find((g: any) => g.name === 'ALL_CALLERS_ACCOUNTED') : null;
  const unaccounted: any[] = callersGate?.unaccounted ?? [];

  const savePolicy = async () => {
    try {
      await api('PUT', `/plans/${planId}/policy`, { policy_document: JSON.parse(policy), ...(noPassRole ? { passrole_not_needed: true } : {}) });
      setMsg('Policy re-validated and marked reviewed.'); setNoPassRole(false); reload();
    }
    catch (e: any) { setMsg(e.message); }
  };
  const execute = async () => {
    if (!confirm('Start the approval-gated migration workflow? Each production step still needs an approver.')) return;
    try { await api('POST', `/plans/${planId}/execute`); setMsg('Execution started. Approvals will appear on the Approvals page.'); reload(); }
    catch (e: any) { setMsg(e.message); }
  };

  const stop = async () => {
    const reason = prompt('Stop this run? Access Key Migration Assistant stops the workflow and cancels its open approvals. It does not undo '
      + 'changes already made: the audit trail will list them. Reason for stopping (recorded):');
    if (!reason?.trim()) return;
    try {
      const r = await api('POST', `/plans/${planId}/stop`, { reason });
      setMsg(`Run stopped. ${r.changes?.length ? `${r.changes.length} change(s) were already made: see below.` : 'Nothing had been changed in the account.'} ${r.note}`);
      reload();
    } catch (e: any) { setMsg(e.message); }
  };
  const confirmCallers = async () => {
    const ips = [...new Set(unaccounted.filter((c, i) => picked[i]).map((c) => c.source_ip).filter(Boolean))];
    if (!ips.length) return;
    if (!confirm(`Record ${ips.join(', ')} as ${plan.target?.resource_arn}? Only confirm calls you know come from this `
      + 'workload: a caller that is something else still needs the key, and deactivating it would break that caller.')) return;
    try {
      await api('POST', `/keys/${plan.key_id}/consumers`, { type: 'MIGRATION_TARGET', resource_arn: plan.target?.resource_arn,
        region: plan.target?.region, match_rules: [{ source_ips: ips }],
        description: `Confirmed on plan ${plan.plan_id} as this workload's calls` });
      setPicked({}); setMsg('Recorded. Execute again: preflight re-checks every caller.'); reload();
    } catch (e: any) { setMsg(e.message); }
  };

  return (
    <>
      <div className="page-h">
        <div><h2>Plan {plan.plan_id} <span className="badge b-blue">{plan.status}</span></h2>
          <p className="muted">{plan.pattern} for {plan.key_id_masked} ({plan.user_name}, {plan.account_id}) | requested by {plan.requested_by} on {day(plan.created_at)}</p></div>
        {isOp && <button onClick={execute} disabled={!me?.enable_writes || blocking.length > 0 || !['READY_FOR_REVIEW', 'BLOCKED'].includes(plan.status)}
          title={!me?.enable_writes ? 'Write actions are disabled' : blocking.length ? 'Resolve blocking gates first' : ''}>Execute with approvals</button>}
        {canStop && <button className="danger" onClick={stop} title="Stop the workflow now and cancel its open approvals">Stop run</button>}
      </div>
      {msg && <p className="note">{msg}</p>}
      {plan.error && <p className="error">{plan.error}</p>}
      {plan.next_action && <p className="note"><b>What to do now:</b> {plan.next_action}</p>}
      {(plan.changes_at_stop ?? []).length > 0 && (
        <Section title="Changes the run had made (left in place)">
          <Table rows={plan.changes_at_stop} cols={[['Change', (r) => r.change], ['How to undo it', (r) => <code>{r.undo}</code>]]} />
        </Section>
      )}
      {unaccounted.length > 0 && (
        <Section title="Callers not matched to a consumer">
          <p className="muted">Preflight stopped because these callers of the key are not matched to this workload or a
            registered consumer. An EC2 public IP changes after a stop and start, so calls from the old address no longer
            match. Tick only calls you know come from <code>{plan.target?.resource_arn}</code>.</p>
          <Table rows={unaccounted.map((c, i) => ({ ...c, i }))} cols={[
            ['', (r) => isOp ? <input type="checkbox" checked={!!picked[r.i]} onChange={(e) => setPicked({ ...picked, [r.i]: e.target.checked })} /> : null],
            ['Source IP', (r) => <code>{r.source_ip}</code>], ['Client', (r) => <code>{r.user_agent}</code>], ['Calls', (r) => r.count]]} />
          {isOp && <button onClick={confirmCallers} disabled={!Object.values(picked).some(Boolean)}>These calls are from this workload</button>}
        </Section>
      )}
      {(plan.gates ?? []).some((g: any) => ['SUPPORTED_PATTERN', 'PATTERN_ENABLED'].includes(g.name) && !g.passed) && (
        <p className="note">This plan is guidance only: Access Key Migration Assistant will not execute it in this deployment. Follow the
          customer tasks below; the policy and CloudFormation preview are ready to use.</p>
      )}
      <div className="cols">
        <Section title="Safety gates"><Gates gates={plan.gates} /></Section>
        <Section title="Change summary">
          {plan.narrative?.answer && <p>{plan.narrative.answer}</p>}
          <KV rows={[['Target', <code>{plan.target?.resource_arn}</code>],
            ...(plan.workload_role_arn ? [['Runs as (after)', <code>{plan.workload_role_arn}</code>]] as [string, any][] : []), ['Policy source', plan.policy_source],
            ['Requires code change', plan.requires_code_change ? 'Yes' : 'No'], ['Other consumers suspected', plan.blast_radius?.other_consumers_suspected ? 'Yes - review callers' : 'No']]} />
          <h4>IAM changes</h4><ul>{(plan.template_notes ?? []).map((n: string) => <li key={n}>{n}</li>)}</ul>
          <h4>Customer tasks</h4><ul>{(plan.customer_tasks ?? []).map((t: any, i: number) => <li key={i}><b>{t.task}:</b> {t.detail}</li>)}</ul>
        </Section>
      </div>
      <div className="cols">
        <Section title="Least-privilege policy" right={<span className="muted">{plan.policy_summary?.actions} actions across {(plan.policy_summary?.services ?? []).join(', ')}</span>}>
          <p className="muted">Derived from observed activity. Observed usage is evidence, not a complete statement of business requirements: an owner must review it.</p>
          <textarea className="code" rows={16} value={policy} onChange={(e) => setPolicy(e.target.value)} readOnly={!isOp} />
          {isOp && passRoleGate && !passRoleGate.passed && (
            <label style={{ display: 'block', margin: '8px 0' }}>
              <input type="checkbox" checked={noPassRole} onChange={(e) => setNoPassRole(e.target.checked)} />{' '}
              This workload does not need iam:PassRole (recorded as your confirmation in the audit trail)
            </label>
          )}
          {isOp && <button onClick={savePolicy}>Validate and mark reviewed</button>}
          <h4>Access Analyzer findings</h4>
          <Table rows={plan.policy_validation_findings} empty="No findings." cols={[['Type', (r) => r.findingType], ['Issue', (r) => r.issueCode], ['Detail', (r) => r.details]]} />
        </Section>
        <Section title="CloudFormation change preview"><Json value={plan.cfn_template} /></Section>
      </div>
      <div className="cols">
        <Section title="Workload change"><Json value={{ ...plan.workload_change, task_definition_input: plan.workload_change?.task_definition_input ? '(new revision, see removed entries)' : undefined }} max={300} /></Section>
        <Section title="Rollback and validation">
          <ol>{(plan.rollback_steps ?? []).map((s: string) => <li key={s}>{s}</li>)}</ol>
          <KV rows={[['Health alarms', (plan.validation_plan?.health_alarms ?? []).join(', ') || 'none configured'],
            ...(plan.pattern === 'LAMBDA_EXECUTION_ROLE' ? [['Function metrics', 'Errors and Invocations, read at validation and during observation']] as [string, any][] : []),
            ...((plan.role_chains ?? []).length ? [['Roles the key assumes', (plan.role_chains ?? []).map((c: any) => c.role_arn).join(', ')]] as [string, any][] : []),
            ['Cut-over grace', `${plan.validation_plan?.cutover_grace_minutes} min`], ['Observation window', `${plan.validation_plan?.observation_window_days} days`]]} />
          <ul>{(plan.validation_plan?.checks ?? []).map((c: string) => <li key={c}>{c}</li>)}</ul>
        </Section>
      </div>
      <Section title="Audit trail">
        <Table rows={data.audit} cols={[['When', (r) => r.at], ['Event', (r) => <code>{r.event_type}</code>], ['Actor', (r) => r.actor], ['Outcome', (r) => r.outcome]]} />
      </Section>
    </>
  );
}
