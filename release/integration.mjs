#!/usr/bin/env node
// Prepared acceptance runner. No database provisioning, account updates, publishing or deployment.
import { randomBytes, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, statSync, chmodSync } from 'node:fs';
import assert from 'node:assert/strict';
const [mode,configPath,statePath] = process.argv.slice(2);
const check = (condition,label) => assert.ok(condition,label);
const secret = name => { const value=process.env[name]; check(typeof value==='string' && value.length>0,'required environment variable missing'); return value; };
const privateRead = path => {
  check(path && (statSync(path).mode & 0o077)===0,'private fixture must have mode 600');
  return JSON.parse(readFileSync(path,'utf8'));
};
const save = (path,data,fresh=false) => {
  check(path,'private state path required');
  writeFileSync(path,JSON.stringify(data,null,2)+'\n',{mode:0o600,flag:fresh?'wx':'w'}); chmodSync(path,0o600);
};
function origin(value) {
  const url=new URL(value);
  check(!url.username && !url.password && !url.search && !url.hash && url.pathname==='/','plain origin required');
  check(url.protocol==='https:' || (url.protocol==='http:' && ['localhost','127.0.0.1','[::1]'].includes(url.hostname)),'HTTPS or loopback required');
  return url.origin;
}
const sorted = values => [...values].sort();
const equal = (a,b,label) => check(JSON.stringify(sorted(a))===JSON.stringify(sorted(b)),label);
async function request(url,options={}) {
  const response=await fetch(url,{...options,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000)});
  let data;try {data=await response.json();} catch {data=null;}
  return {status:response.status,data,headers:response.headers};
}
function basic(id,value) {
  const encode=v=>new URLSearchParams({v}).toString().slice(2);
  return 'Basic '+Buffer.from(`${encode(id)}:${encode(value)}`).toString('base64');
}
async function token(runtime,client,flow,patch={},wrongSecret=false) {
  const form=new URLSearchParams({grant_type:'authorization_code',client_id:client.id,code:flow.code,
    redirect_uri:client.redirectUri,code_verifier:flow.verifier,...patch});
  const headers={'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'};
  if (client.type==='confidential' || wrongSecret) headers.Authorization=basic(client.id,wrongSecret?'invalid-fixture-credential':secret(client.secretEnv));
  return request(new URL('/oauth/token',runtime.baseUrl),{method:'POST',headers,body:form.toString()});
}
async function userInfo(runtime,accessToken,clientId) {
  const url=new URL('/oauth/userinfo',runtime.baseUrl);url.searchParams.set('app_id',clientId);
  return request(url,{headers:{Authorization:`Bearer ${accessToken}`}});
}
function validateToken(result,config,client) {
  check(result.status===200 && typeof result.data?.access_token==='string','successful token exchange required');
  check(result.headers.get('cache-control')?.includes('no-store'),'token must not be cached');
  check(result.data.expires_in===3600 && result.data.token_type?.toLowerCase()==='bearer','default token lifetime/type mismatch');
  // Claims inspection is an assertion only; acceptance also requires both signed-token UserInfo endpoints below.
  const claims=JSON.parse(Buffer.from(result.data.access_token.split('.')[1],'base64url').toString());
  check(claims.exp-claims.iat===3600 && claims.exp> Date.now()/1000 && claims.iss===config.issuer && claims.aud===client.id && claims.app_id===client.id,'token claims mismatch');
  check(claims.sub===secret(config.subjectEnv),'unexpected fixture identity');
}
async function main() {
  check(['prepare','exchange','identities-baseline','identities','public'].includes(mode),'use prepare, exchange, identities-baseline, identities or public');
  const config=JSON.parse(readFileSync(configPath,'utf8'));
  check(config.runtimes.length===2 && new Set(config.runtimes.map(r=>r.name)).size===2,'two distinct IAM runtimes required');
  config.runtimes.forEach(r=>{r.baseUrl=origin(r.baseUrl);check(/^[a-z0-9_-]+$/.test(r.name),'invalid runtime label');});
  check(new Set(config.runtimes.map(r=>r.baseUrl)).size===2,'distinct runtime URLs required');
  check(config.clients.length===2 && new Set(config.clients.map(c=>c.type)).size===2 && config.clients.some(c=>c.type==='public') && config.clients.some(c=>c.type==='confidential'),'public/confidential fixtures required');
  if(mode==='prepare') {
    check(config.environment==='staging','staging fixtures required');
    const flows=[];
    for (const runtime of config.runtimes) for(const client of config.clients) {
      const verifier=randomBytes(32).toString('base64url'),state=randomBytes(32).toString('base64url');
      const url=new URL('/oauth/authorize',runtime.baseUrl);
      url.search=new URLSearchParams({response_type:'code',client_id:client.id,redirect_uri:client.redirectUri,state,
        code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',scope:'openid profile email'}).toString();
      flows.push({runtime:runtime.name,clientId:client.id,verifier,state,authorizeUrl:url.href,callbackUrl:''});
    }
    save(statePath,{createdAt:Date.now(),flows},true);
    console.log('PASS prepared private authorization fixtures; complete browser consent and fill callbackUrl locally');return;
  }
  if(mode==='exchange') {
    check(config.environment==='staging' && process.env.IAM_INTEGRATION_ALLOW_CODE_CONSUMPTION==='approved-staging-fixtures','code-consumption approval required');
    const state=privateRead(statePath);
    check(state.flows?.length===4,'four fresh authorization flows required');
    for (const flow of state.flows) {
      const runtime=config.runtimes.find(r=>r.name===flow.runtime),client=config.clients.find(c=>c.id===flow.clientId);
      check(runtime && client,'fixture binding mismatch');
      const callback=new URL(flow.callbackUrl),expected=new URL(client.redirectUri);
      check(callback.origin===expected.origin && callback.pathname===expected.pathname,'callback target mismatch');
      for(const key of ['code','state','error'])check(callback.searchParams.getAll(key).length<=1,'duplicate callback parameter');
      check(!callback.searchParams.has('error') && callback.searchParams.get('state')===flow.state,'callback state/error mismatch');
      flow.code=callback.searchParams.get('code');check(flow.code,'authorization code required');
      let result=await token(runtime,client,flow,{},true);
      check(result.status===401 && result.data?.error==='invalid_client','invalid credential must fail before consumption');
      result=await token(runtime,client,flow,{redirect_uri:'https://unregistered.invalid/callback'});
      check(result.status===400 && result.data?.error==='invalid_grant','unregistered redirect must fail');
      result=await token(runtime,client,flow,{code_verifier:'z'.repeat(43)});
      check(result.status===400 && result.data?.error==='invalid_grant','incorrect S256 verifier must fail');
      // Two runtimes share the same database contract: this tests the actual atomic RPC across both processes.
      const results=await Promise.all(Array.from({length:16},(_,i)=>token(config.runtimes[i%2],client,flow)));
      const successes=results.filter(r=>r.status===200);
      check(successes.length===1 && results.every(r=>r.status===200 || (r.status===400 && r.data?.error==='invalid_grant')),'exactly one concurrent consumption required');
      validateToken(successes[0],config,client);
      flow.accessToken=successes[0].data.access_token;
      result=await token(runtime,client,flow);check(result.status===400 && result.data?.error==='invalid_grant','replay must fail');
      const observed=[];
      for(const peer of config.runtimes) {
        const info=await userInfo(peer,flow.accessToken,client.id);
        check(info.status===200 && info.data?.sub===secret(config.subjectEnv) && info.data.app_id===client.id,'UserInfo acceptance mismatch');
        check(info.headers.get('cache-control')?.includes('no-store'),'UserInfo must not be cached');
        check(client.expectedPermissions.length>0,'nonempty pre-provisioned scope fixtures required');
        equal(info.data.roles,client.expectedRoles,'role scope mismatch');equal(info.data.permissions,client.expectedPermissions,'permission scope mismatch');
        observed.push({roles:info.data.roles,permissions:info.data.permissions});
        const other=config.clients.find(c=>c.id!==client.id);
        check((await userInfo(peer,flow.accessToken,other.id)).status===401,'cross-app audience override must fail');
      }
      equal(observed[0].permissions,observed[1].permissions,'runtime permission parity mismatch');
      save(statePath,state);console.log(`PASS ${flow.runtime}/${client.type}: credentials, redirect, PKCE, concurrency, replay, scope parity`);
    }
    check(JSON.stringify(sorted(config.clients[0].expectedPermissions))!==JSON.stringify(sorted(config.clients[1].expectedPermissions)),'distinct cross-app grants required');return;
  }
  if(mode==='identities' || mode==='identities-baseline') {
    check(config.revoked.length===2 && ['banned','deleted'].every(k=>config.revoked.some(f=>f.kind===k)),'banned/deleted fixtures required');
    const baseline=mode==='identities' ? privateRead(statePath) : {checkedAt:Date.now(),fixtures:[]};
    check(Date.now()-baseline.checkedAt<3600000,'fresh active-identity baseline required');
    for(const fixture of config.revoked) {
      const accessToken=secret(fixture.tokenEnv),fingerprint=createHash('sha256').update(accessToken).digest('hex');
      const claims=JSON.parse(Buffer.from(accessToken.split('.')[1],'base64url').toString());
      check(claims.exp>Date.now()/1000 && claims.iss===config.issuer && claims.aud===fixture.clientId && claims.sub===secret(fixture.subjectEnv),'fresh correctly bound revoked-account token required');
      if(mode==='identities')check(baseline.fixtures.some(f=>f.kind===fixture.kind && f.fingerprint===fingerprint),'token must have passed the active-account baseline');
      for(const runtime of config.runtimes) {
        const result=await userInfo(runtime,accessToken,fixture.clientId);
        check(result.status===(mode==='identities'?401:200),'account baseline/revocation mismatch');
        if(mode==='identities-baseline')check(result.data?.sub===secret(fixture.subjectEnv),'baseline identity mismatch');
        console.log(`PASS ${runtime.name}/${fixture.kind}: ${mode==='identities'?'revoked identity denied':'active identity baseline verified'}`);
      }
      if(mode==='identities-baseline')baseline.fixtures.push({kind:fixture.kind,fingerprint});
    }
    if(mode==='identities-baseline')save(statePath,baseline,true);
    return;
  }
  const base=origin(secret(config.supabaseUrlEnv));
  const key=secret(config.publishableKeyEnv),auth=secret(config.authenticatedJwtEnv);
  async function rest(query,bearer=key) {return request(`${base}/rest/v1/${query}`,{headers:{apikey:key,Authorization:`Bearer ${bearer}`}});}
  const projection='id,name,description,release_date,avatar_url,illustration_key,status,app_type,homepage_url';
  let result=await rest(`apps?select=${projection}&order=name.asc&limit=1`);
  check(result.status===200 && Array.isArray(result.data),'safe app projection unavailable');
  for(const [role,bearer] of [['anon',key],['authenticated',auth]]) {
    for(const table of ['apps','iam_roles','iam_role_permissions','oauth_codes','app_permissions','app_requests']) {
      result=await rest(`${table}?select=*&limit=1`,bearer);check([401,403].includes(result.status),'restricted SELECT must be denied');
    }
    result=await rest('iam_user_roles?select=user_id,role_id,app_id&limit=100',bearer);
    if(role==='anon')check([401,403].includes(result.status),'anonymous membership SELECT must be denied');
    else check(result.status===200 && Array.isArray(result.data) && result.data.length>0 && result.data.every(r=>r.user_id===secret(config.subjectEnv)),'own-role RLS mismatch');
  }
  for(const table of ['blog_posts','blog_comments','app_docs_pages','app_legal_docs']) {
    result=await rest(`${table}?select=*&limit=1`);check(result.status===200 && Array.isArray(result.data),'public content unavailable');
  }
  result=await rest('app_remote_configs?select=app_id,is_enabled&limit=100');
  check(result.status===200 && Array.isArray(result.data) && result.data.every(r=>r.is_enabled===true),'disabled remote config leakage');
  result=await rest(`app_remote_configs?select=app_id&app_id=eq.${encodeURIComponent(secret(config.disabledRemoteAppEnv))}`);
  check(result.status===200 && Array.isArray(result.data) && result.data.length===0,'known disabled remote config must be hidden');
  console.log('PASS database REST grants, own-role RLS, public content and enabled remote config access (GET only)');
}
main().catch(()=>{console.error('FAIL integration acceptance; details suppressed to protect private fixtures');process.exitCode=1;});
