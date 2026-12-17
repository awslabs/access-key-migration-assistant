// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import { Amplify } from 'aws-amplify';
import { fetchAuthSession, signInWithRedirect, signOut } from 'aws-amplify/auth';
import 'aws-amplify/auth/enable-oauth-listener';
import { RuntimeConfig } from './config';

export function configureAuth(cfg: RuntimeConfig) {
  if (cfg.demo) return;
  // The deployed dashboard address only. A local development copy (npm run dev) also signs in at its own address,
  // which the user pool accepts only if the deployment was made with -c allowLocalhostCallback=true.
  const here = `${window.location.origin}/`;
  const redirects = here.startsWith('http://localhost') && here !== cfg.redirectUrl ? [cfg.redirectUrl!, here] : [cfg.redirectUrl!];
  Amplify.configure({
    Auth: {
      Cognito: {
        userPoolId: cfg.userPoolId!,
        userPoolClientId: cfg.userPoolClientId!,
        loginWith: {
          oauth: {
            domain: cfg.cognitoDomain!,
            scopes: ['openid', 'email', 'profile'],
            redirectSignIn: redirects,
            redirectSignOut: redirects,
            responseType: 'code',
          },
        },
      },
    },
  });
}

/** ID token for the API Gateway Cognito authorizer (carries email and cognito:groups). */
export async function idToken(): Promise<string> {
  const session = await fetchAuthSession();
  const t = session.tokens?.idToken?.toString();
  if (!t) {
    await signInWithRedirect();
    throw new Error('Redirecting to sign-in');
  }
  return t;
}

export async function isSignedIn(): Promise<boolean> {
  try {
    const s = await fetchAuthSession();
    return !!s.tokens?.idToken;
  } catch {
    return false;
  }
}

export const login = () => signInWithRedirect();
export const logout = () => signOut();
