#!/usr/bin/env bun
// Read-only catalogue verification against an owner-provided connection. No schema/data writes.
import { SQL } from 'bun';
import assert from 'node:assert/strict';
const url=process.env.IAM_RELEASE_DATABASE_URL;
if(!url){console.error('FAIL IAM_RELEASE_DATABASE_URL is required');process.exit(1);}
let db;
try {
  db=new SQL(url,{max:1,connectionTimeout:10});
  await db.begin(async tx=>{
    await tx`SET TRANSACTION READ ONLY`;
    const fn='public.consume_oauth_code_v1(text,text,text,uuid,text,text,text)';
    for(const role of ['anon','authenticated','service_role']) {
      const [row]=await tx`SELECT has_function_privilege(${role},${fn},'EXECUTE') AS allowed`;
      assert.equal(row.allowed,role==='service_role');
    }
    const safe=['id','name','description','release_date','avatar_url','illustration_key','status','app_type','homepage_url'];
    const [{columns}]=await tx`SELECT array_agg(column_name::text) AS columns FROM information_schema.columns WHERE table_schema='public' AND table_name='apps'`;
    assert.ok(columns.length>0);
    for(const role of ['anon','authenticated']) {
      const [all]=await tx`SELECT has_table_privilege(${role},'public.apps','SELECT') AS allowed`;
      assert.equal(all.allowed,false);
      for(const column of columns) {
        const [row]=await tx`SELECT has_column_privilege(${role},'public.apps',${column},'SELECT') AS allowed`;
        assert.equal(row.allowed,safe.includes(column));
      }
      for(const table of ['oauth_codes','iam_roles','iam_role_permissions','app_permissions','telebot_subscribers']) {
        const [row]=await tx`SELECT has_table_privilege(${role},${'public.'+table},'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS allowed`;
        assert.equal(row.allowed,false);
      }
      const [membership]=await tx`SELECT has_table_privilege(${role},'public.iam_user_roles','SELECT') AS read,
        has_table_privilege(${role},'public.iam_user_roles','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS write`;
      assert.equal(membership.read,role==='authenticated');assert.equal(membership.write,false);
      for(const table of ['blog_posts','blog_comments','app_docs_pages','app_legal_docs','app_remote_configs']) {
        const [row]=await tx`SELECT has_table_privilege(${role},${'public.'+table},'SELECT') AS read,
          has_table_privilege(${role},${'public.'+table},'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS write`;
        assert.equal(row.read,true);assert.equal(row.write,false);
      }
      const [requests]=await tx`SELECT has_table_privilege(${role},'public.app_requests','SELECT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS unsafe,
        has_column_privilege(${role},'public.app_requests','created_at','INSERT') AS timestamp_insert`;
      assert.equal(requests.unsafe,false);assert.equal(requests.timestamp_insert,false);
      for(const column of ['id','app_name','team_email','redirect_uris','url']) {
        const [row]=await tx`SELECT has_column_privilege(${role},'public.app_requests',${column},'INSERT') AS allowed`;
        assert.equal(row.allowed,true);
      }
      const [sequences]=await tx`SELECT count(*)::int AS unsafe FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='public' AND c.relkind='S' AND has_sequence_privilege(${role},c.oid,'USAGE,SELECT,UPDATE')`;
      assert.equal(sequences.unsafe,0);
    }
    const rows=await tx`SELECT c.relname,c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relname IN ('iam_user_roles','app_remote_configs','app_requests')`;
    assert.equal(rows.length,3);assert.ok(rows.every(r=>r.relrowsecurity));
  });
  console.log('PASS read-only function, column/table, sequence and RLS catalogue checks; validate row policies with integration public mode');
} catch {console.error('FAIL read-only grant contract check; details suppressed');process.exitCode=1;}
finally {if(db)try {await db.close();} catch {console.error('FAIL read-only connection close; details suppressed');process.exitCode=1;}}
