// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react';
import { Hub } from 'aws-amplify/utils';
import { Link, NavLink, Route, Routes, useLocation } from 'react-router-dom';
import { getConfig } from './config';
import { isSignedIn, login, logout } from './auth';
import { useApi } from './hooks';
import Inventory from './pages/Inventory';
import KeyDetail from './pages/KeyDetail';
import Coverage from './pages/Coverage';
import Plans from './pages/Plans';
import PlanDetail from './pages/PlanDetail';
import Approvals from './pages/Approvals';

export default function App() {
  const cfg = getConfig();
  const [ready, setReady] = useState(cfg.demo);
  const [authError, setAuthError] = useState<string | null>(null);
  useEffect(() => {
    if (cfg.demo) return;
    // After the Cognito redirect the URL carries ?code=...; Amplify exchanges it asynchronously.
    // Calling login() before that finishes would bounce the user back to Cognito in a loop,
    // so on a redirect return we wait for the Hub event instead.
    const returning = new URLSearchParams(window.location.search).has('code');
    const stop = Hub.listen('auth', ({ payload }) => {
      if (payload.event === 'signedIn' || payload.event === 'signInWithRedirect') setReady(true);
      if (payload.event === 'signInWithRedirect_failure') setAuthError('Sign-in failed. Check that your user exists and belongs to an access-key-migration-* group.');
    });
    isSignedIn().then((ok) => {
      if (ok) setReady(true);
      else if (!returning) login();
    });
    return stop;
  }, []);
  if (authError) return <div className="center"><p className="error">{authError}</p><button onClick={() => login()}>Try again</button></div>;
  if (!ready) return <div className="center">Signing in...</div>;
  return <Shell />;
}

function Shell() {
  const cfg = getConfig();
  const { data: me } = useApi<any>('/config');
  const { pathname } = useLocation();
  // Key detail pages belong to Inventory, the same way plan pages keep Plans highlighted.
  const onInventory = pathname === '/' || pathname.startsWith('/keys/');
  return (
    <div className="app">
      <header>
        <div className="brand">Access Key Migration Assistant <span>AI</span></div>
        <nav>
          <NavLink to="/" end className={() => (onInventory ? 'active' : '')}>Inventory</NavLink>
          <NavLink to="/coverage">Coverage</NavLink>
          <NavLink to="/plans">Plans</NavLink>
          <NavLink to="/approvals">Approvals</NavLink>
        </nav>
        <div className="me">
          {cfg.demo && <span className="badge b-blue">Demo data</span>}
          {me && <span className={`badge ${me.enable_writes ? 'b-red' : 'b-green'}`}>{me.enable_writes ? 'Writes enabled' : 'Read-only'}</span>}
          {me && <span className="muted">{me.user} ({(me.groups || []).join(', ') || 'no group'})</span>}
          {!cfg.demo && <button className="link" onClick={() => logout()}>Sign out</button>}
        </div>
      </header>
      <main>
        <Routes>
          <Route path="/" element={<Inventory />} />
          <Route path="/keys/:keyId" element={<KeyDetail me={me} />} />
          <Route path="/coverage" element={<Coverage />} />
          <Route path="/plans" element={<Plans />} />
          <Route path="/plans/:planId" element={<PlanDetail me={me} />} />
          <Route path="/approvals" element={<Approvals me={me} />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>
      <footer>No key is ever labelled "safe to delete". Labels describe observed evidence within the covered window.</footer>
    </div>
  );
}

function NotFound() {
  const { pathname } = useLocation();
  return (
    <>
      <div className="page-h"><h2>Page not found</h2></div>
      <p className="muted">There is no Access Key Migration Assistant page at <code>{pathname}</code>.</p>
      <p><Link to="/">Go to Inventory</Link></p>
    </>
  );
}
