// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { useApi } from '../hooks';
import { Section, day } from '../components';

export default function Coverage() {
  const { data, error } = useApi<any>('/coverage');
  if (error) return <p className="error">{error}</p>;
  return (
    <>
      <div className="page-h"><h2>Telemetry coverage</h2></div>
      <p className="muted">Evidence is only as good as the logs behind it. These gaps are shown next to every key in the affected account.</p>
      {(data?.accounts ?? []).map((c: any) => (
        <Section key={c.account_id} title={`Account ${c.account_id}`} right={<span className={`badge ${c.sufficient ? 'b-green' : 'b-red'}`}>{c.sufficient ? 'Queryable' : 'Insufficient'}</span>}>
          <div className="stats">
            <div><b>{c.covered_days}</b><span>days of logs</span></div>
            <div><b>{day(c.earliest_log_date)}</b><span>earliest log</span></div>
            <div><b>{c.management_events}</b><span>management events</span></div>
            <div><b>{(c.data_events ?? []).length}</b><span>data event types</span></div>
            <div><b>{c.multi_region ? 'yes' : 'no'}</b><span>multi-Region trail</span></div>
            <div><b>{c.retention_days_configured ?? '-'}</b><span>lifecycle expiry (days)</span></div>
          </div>
          <ul className="gaps">{(c.gaps ?? []).map((g: any) => <li key={g.code} className={`sev-${g.severity}`}><b>{g.severity}</b> {g.message}</li>)}</ul>
          <p className="muted">Trails: {(c.trails ?? []).map((t: any) => `${t.name} (${t.organization_trail ? 'org, ' : ''}${t.multi_region ? 'multi-Region' : t.home_region}${t.queried ? ', queried' : ', not queried'})`).join('; ') || 'none'}</p>
        </Section>
      ))}
    </>
  );
}
