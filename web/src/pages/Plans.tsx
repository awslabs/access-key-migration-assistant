// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { Link } from 'react-router-dom';
import { useApi } from '../hooks';
import { Table, day } from '../components';

export default function Plans() {
  const { data, error } = useApi<any>('/plans', 15000);
  if (error) return <p className="error">{error}</p>;
  return (
    <>
      <div className="page-h"><h2>Remediation plans</h2></div>
      <Table rows={data?.plans} empty="No plans yet. Open a key and generate a migration plan."
        cols={[['Plan', (r) => <Link to={`/plans/${r.plan_id}`}>{r.plan_id}</Link>], ['Key', (r) => r.key_id_masked ?? r.key_id],
          ['Account', (r) => r.account_id], ['Pattern', (r) => r.pattern], ['Target', (r) => <code>{r.target?.resource_arn}</code>],
          ['Status', (r) => <span className="badge b-blue">{r.status}</span>], ['Requested by', (r) => r.requested_by], ['Created', (r) => day(r.created_at)]]} />
    </>
  );
}
