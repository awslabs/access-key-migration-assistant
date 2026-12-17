// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
export interface RuntimeConfig {
  demo: boolean;
  apiUrl?: string;
  region?: string;
  userPoolId?: string;
  userPoolClientId?: string;
  cognitoDomain?: string;
  redirectUrl?: string;
}

let cfg: RuntimeConfig = { demo: true };

const REQUIRED: (keyof RuntimeConfig)[] = ['apiUrl', 'region', 'userPoolId', 'userPoolClientId', 'cognitoDomain', 'redirectUrl'];

/**
 * Loads /config.json written by the CDK deployment.
 * Demo data is used ONLY when explicitly requested (npm run demo, or ?demo in a dev build).
 * A production build never silently falls back to demo data: CloudFront answers a missing
 * config.json with index.html, which would otherwise look like a working dashboard full of fake keys.
 */
export async function loadConfig(): Promise<RuntimeConfig> {
  const forceDemo = import.meta.env.VITE_DEMO === 'true' || (import.meta.env.DEV && new URLSearchParams(location.search).has('demo'));
  if (forceDemo) {
    cfg = { demo: true };
    return cfg;
  }
  let r: Response;
  try {
    r = await fetch('/config.json', { cache: 'no-store' });
  } catch (e) {
    throw new Error(`Could not load /config.json: ${(e as Error).message}`);
  }
  const type = r.headers.get('content-type') ?? '';
  if (!r.ok || !type.includes('json')) {
    if (import.meta.env.DEV) {
      console.warn('[access-key-migration] /config.json not found in dev server: using demo data. Run "npm run demo" to make this explicit.');
      cfg = { demo: true };
      return cfg;
    }
    throw new Error('/config.json is missing. Redeploy the access-key-migration-api stack after "npm run build" in web/.');
  }
  const loaded = (await r.json()) as Partial<RuntimeConfig>;
  const missing = REQUIRED.filter((k) => !loaded[k]);
  if (missing.length) throw new Error(`/config.json is missing: ${missing.join(', ')}`);
  cfg = { ...loaded, demo: false };
  return cfg;
}

export const getConfig = () => cfg;
