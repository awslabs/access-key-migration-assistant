// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { getConfig } from './config';
import { idToken } from './auth';
import { demoApi } from './demo/fixtures';

/** An API error response; `data` keeps any extra fields the API returned (e.g. started_at). */
export class ApiError extends Error {
  status: number;
  data: any;
  constructor(status: number, message: string, data: any) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const cfg = getConfig();
  if (cfg.demo) return demoApi(method, path, body) as Promise<T>;
  const token = await idToken();
  const send = () => fetch(cfg.apiUrl!.replace(/\/$/, '') + path, {
    method,
    headers: { 'Content-Type': 'application/json', Authorization: token },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // The first request after a quiet spell can fail (a cold Lambda can pass API Gateway's 29 s limit, or the
  // connection is dropped). Retry reads once; never retry writes, which may already have been applied.
  let r: Response;
  try {
    r = await send();
    if (method === 'GET' && [502, 503, 504].includes(r.status)) r = await new Promise((ok) => setTimeout(ok, 1500)).then(send);
  } catch (e) {
    if (method !== 'GET') throw new Error('The request did not reach Access Key Migration Assistant (network error). Check the result before trying again.');
    r = await new Promise((ok) => setTimeout(ok, 1500)).then(send);
  }
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) throw new Error('Your session has expired. Refresh the page to sign in again.');
  if (r.status === 403) throw new ApiError(r.status, (data as any).error || 'Your user is not in the access-key-migration group this action needs.', data);
  if (!r.ok) throw new ApiError(r.status, (data as any).error || (data as any).message || r.statusText, data);
  return data as T;
}
