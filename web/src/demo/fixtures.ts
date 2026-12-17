// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
/* Demo mode: serves data produced by demo/generate_fixtures.py (the real Access Key Migration Assistant models
   on synthetic CloudTrail aggregates). No AWS calls are made. */
import raw from './data.json';

const data: any = JSON.parse(JSON.stringify(raw));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function match(path: string, re: RegExp) {
  const m = path.match(re);
  return m ? m.slice(1) : null;
}

export async function demoApi(method: string, fullPath: string, body?: any): Promise<any> {
  await sleep(200);
  const path = fullPath.split('?')[0];
  let m: string[] | null;
  if (method === 'GET' && path === '/config') return data.config;
  if (method === 'GET' && path === '/keys') return { keys: data.keys, count: data.keys.length };
  if (method === 'GET' && (m = match(path, /^\/keys\/([A-Z0-9-]+)$/))) {
    const b = data.bundles[m[0]];
    if (!b) throw new Error('Key not found');
    return b;
  }
  if (method === 'POST' && (m = match(path, /^\/keys\/([A-Z0-9]+)\/ask$/))) {
    await sleep(900);
    return data.answers[m[0]];
  }
  if (method === 'POST' && match(path, /^\/keys\/([A-Z0-9]+)\/(owner|consumers)$/)) {
    return { note: 'Demo mode: saved locally only.', ...body };
  }
  if (method === 'GET' && path === '/coverage') return { accounts: data.coverage };
  if (method === 'GET' && path === '/rotation-policies') return { policies: [] };
  if (method === 'GET' && path === '/scan') return { status: 'SUCCEEDED', running: false, started_at: data.generated_at ?? null, stopped_at: data.generated_at ?? null };
  if (method === 'POST' && path === '/scan') return { execution_arn: 'demo' };
  if (method === 'GET' && path === '/plans') return { plans: data.plans };
  if (method === 'POST' && path === '/plans') {
    const existing = data.plans.find((p: any) => p.key_id === body?.key_id) ?? data.plans[0];
    return { plan_id: existing.plan_id, execution_arn: 'demo' };
  }
  if (method === 'GET' && (m = match(path, /^\/plans\/([a-f0-9]+)$/))) {
    const plan = data.plan_details[m[0]];
    if (!plan) throw new Error('Plan not found');
    return { plan, audit: data.audit[m[0]] ?? [] };
  }
  if (method === 'PUT' && (m = match(path, /^\/plans\/([a-f0-9]+)\/policy$/))) {
    const plan = data.plan_details[m[0]];
    plan.policy_document = body.policy_document;
    plan.policy_reviewed = true;
    data.audit[m[0]].push({ at: new Date().toISOString(), event_type: 'POLICY_REVISED', actor: data.config.user, outcome: 'OK' });
    return { plan };
  }
  if (method === 'POST' && match(path, /^\/plans\/([a-f0-9]+)\/execute$/)) throw new Error('Demo plan is already executing.');
  if (method === 'POST' && (m = match(path, /^\/plans\/([a-f0-9]+)\/stop$/))) {
    const plan = data.plan_details[m[0]];
    if (!plan) throw new Error('Plan not found');
    plan.status = 'STOPPED';
    plan.next_action = 'The run was stopped. It had not changed anything in the account. Generate a new plan to try again.';
    for (const a of data.approvals) if (a.plan_id === m[0] && a.status === 'PENDING') a.status = 'CANCELLED';
    if (!data.audit[m[0]]) data.audit[m[0]] = [];
    data.audit[m[0]].push({ at: new Date().toISOString(), event_type: 'EXECUTION_STOPPED', actor: data.config.user, outcome: 'STOPPED' });
    return { stopped_execution: true, closed: true, status: 'STOPPED', changes: [], note: 'Demo mode: nothing was running.' };
  }
  if (method === 'GET' && path === '/approvals') return { approvals: data.approvals.filter((a: any) => a.status === 'PENDING') };
  if (method === 'POST' && (m = match(path, /^\/approvals\/([a-f0-9]+)$/))) {
    const a = data.approvals.find((x: any) => x.approval_id === m![0]);
    if (!a) throw new Error('No pending approval');
    a.status = body.decision === 'APPROVE' ? 'APPROVED' : 'REJECTED';
    const log = data.audit[a.plan_id] ?? [];
    log.push({ at: new Date().toISOString(), event_type: `APPROVAL_${a.status}`, actor: data.config.user, outcome: 'OK' });
    if (a.status === 'APPROVED') log.push({ at: new Date().toISOString(), event_type: 'DEPLOY_ROLE_STARTED', actor: data.config.user, outcome: 'OK' });
    return { approval: { decision: a.status, approver: data.config.user } };
  }
  if (method === 'POST' && path === '/rotation-policies') {
    return { policy: { ...body, status: 'PENDING_APPROVAL' }, next: 'Demo mode: an approver would approve this policy.' };
  }
  throw new Error(`Demo mode: ${method} ${path} is not simulated`);
}
