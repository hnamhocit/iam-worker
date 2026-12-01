#!/usr/bin/env bun
// Local-only verification: synthetic keys, no network or database access.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { signAccessToken as workerSign, verifyAccessToken as workerVerify } from '../src/utils/jwt.ts';
import { signAccessToken as webSign, verifyAccessToken as webVerify } from '../../iam-web/src/lib/oauth/jwt.ts';
const saved = { ...process.env };
const env = { VNTEZ_JWT_ISSUER: 'https://expiry.invalid', VNTEZ_JWT_SECRET: randomBytes(48).toString('hex') };
try {
  Object.assign(process.env, env);
  delete process.env.VNTEZ_JWT_PRIVATE_KEY; delete process.env.VNTEZ_JWT_PUBLIC_KEY;
  const params = { userId: '00000000-0000-4000-8000-000000000001', clientId: 'expiry-fixture' };
  for (const [name, sign, verify] of [
    ['Worker', p => workerSign(env,p), t => workerVerify(env,t,params.clientId)],
    ['Web', p => webSign(p), t => webVerify(t,params.clientId)],
  ]) {
    const token = await sign(params), claims = await verify(token.accessToken);
    assert.equal(token.expiresIn,3600); assert.equal(claims.exp-claims.iat,3600);
    for (const ttl of [0,-1,1.5,3601]) await assert.rejects(async () => sign({...params,expiresInSeconds:ttl}));
    const short = await sign({...params,expiresInSeconds:1});
    await new Promise(resolve => setTimeout(resolve,1100));
    await assert.rejects(async () => verify(short.accessToken));
    console.log(`PASS ${name}: default/max TTL=3600s; invalid TTL rejected; expired token rejected`);
  }
} finally { process.env = saved; }
