// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api';
import { useApi } from '../hooks';
import { Gates, KV, Section, day } from '../components';

export default function Approvals({ me }: { me: any }) {
  const { data, error, reload } = useApi<any>('/approvals', 15000);
  // Rotation policies need their own approval before any schedule exists.
  const rot = useApi<any>('/rotation-policies?status=PENDING_APPROVAL', 30000);
  const approvePolicy = async (pol: any) => {
    if (!confirm(`Approve rotation every ${pol.interval_days} days for ${pol.user_name}? Access Key Migration Assistant will create new keys, write them to the secret and delete the old key after observation.`)) return;
    try {
      const r: any = await api('POST', `/rotation-policies/${pol.account_id}/${encodeURIComponent(pol.user_name)}/approve`);
      // A policy that skips the approval before each run needs two approvers; the first one only records it.
      setMsg(r.status === 'ACTIVE' ? `Rotation policy approved. First scheduled run: ${day(r.first_scheduled_run)}. ${r.next ?? ''}` : (r.next ?? 'Approval recorded.'));
      rot.reload();
    }
    catch (e: any) { setMsg(e.message); }
  };
  const [comment, setComment] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState('');
  const isApprover = me?.groups?.includes('access-key-migration-approvers');
  const decide = async (id: string, decision: 'APPROVE' | 'REJECT') => {
    try { await api('POST', `/approvals/${id}`, { decision, comment: comment[id] ?? '' }); setMsg(`${decision} recorded.`); reload(); }
    catch (e: any) { setMsg(e.message); }
  };
  if (error) return <p className="error">{error}</p>;
  return (
    <>
      <div className="page-h"><h2>Pending approvals</h2></div>
      <p className="muted">Approvers must differ from the requester and from anyone who reviewed or changed the plan's policy, started the run or created the rotation policy. Every decision is written to the audit trail.</p>
      {msg && <p className="note">{msg}</p>}
      {(data?.approvals ?? []).length === 0 && (rot.data?.policies ?? []).length === 0 && <p className="muted">Nothing waiting for approval.</p>}
      {(rot.data?.policies ?? []).map((pol: any) => (
        <Section key={`${pol.account_id}/${pol.user_name}`} title="Approve a managed rotation policy" right={<span className="muted">{day(pol.created_at)}</span>}>
          <KV rows={[['IAM user', pol.user_name], ['Account', pol.account_id], ['Key', <Link to={`/keys/${pol.key_id_at_creation}`}>{pol.key_id_at_creation}</Link>],
            ['Secret', pol.secret_arn], ['Every', `${pol.interval_days} days`], ['Observation', `${pol.observation_days} days`],
            ['Approval before each run', pol.require_approval_each_run ? 'Yes' : 'No'], ['Consumers', (pol.consumers ?? []).map((c: any) => c.resource_arn || `${c.cluster}/${c.service}`).join(', ')],
            ['Approvals', `${(pol.policy_approvals ?? []).length} of ${pol.approvals_required ?? 1}${(pol.policy_approvals ?? []).length ? ` (${(pol.policy_approvals ?? []).map((a: any) => a.by).join(', ')})` : ''}`],
            ['Requested by', pol.created_by]]} />
          {isApprover ? <div className="row"><button onClick={() => approvePolicy(pol)}>Approve rotation policy</button></div>
            : <p className="muted">Only members of access-key-migration-approvers can decide.</p>}
        </Section>
      ))}
      {(data?.approvals ?? []).map((a: any) => (
        <Section key={a.approval_id} title={a.step_text} right={<span className="muted">{day(a.created_at)}</span>}>
          <KV rows={[['Subject', a.subject], ['Key', a.key_id], ['Account', a.account_id], ['Requested by', a.requested_by],
            ['Context', Object.entries(a.context_summary ?? {}).map(([k, v]) => `${k}: ${v}`).join(' | ')]]} />
          <Gates gates={a.gates} />
          {isApprover ? <div className="row">
            <input placeholder="Comment (change ticket, notes)" value={comment[a.approval_id] ?? ''} onChange={(e) => setComment({ ...comment, [a.approval_id]: e.target.value })} />
            <button onClick={() => decide(a.approval_id, 'APPROVE')}>Approve</button>
            <button className="danger" onClick={() => decide(a.approval_id, 'REJECT')}>Reject</button>
          </div> : <p className="muted">Only members of access-key-migration-approvers can decide.</p>}
        </Section>
      ))}
    </>
  );
}
