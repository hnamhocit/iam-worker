/** Real PostgreSQL test against owner-approved, pre-provisioned test fixtures. No schema setup. */
import { SQL } from "bun";
import { randomBytes, randomUUID, createHash } from "node:crypto";
const url = process.env.IAM_TEST_DATABASE_URL;
const approvedUser = process.env.IAM_TEST_USER_ID;
const approvedClient = process.env.IAM_TEST_CLIENT_ID;
const approvedRedirect = process.env.IAM_TEST_REDIRECT_URI;
if (!url || !approvedUser || !approvedClient || !approvedRedirect || process.env.IAM_TEST_ALLOW_WRITES !== "approved-test-fixtures") {
  console.error("SKIPPED: owner-approved schema, dedicated test database/fixtures and explicit IAM_TEST_ALLOW_WRITES=approved-test-fixtures are required");
  process.exit(2);
}
let db;
try {
  const target = new URL(url);
  if (!["postgres:", "postgresql:"].includes(target.protocol) || !decodeURIComponent(target.pathname).endsWith("_iam_security_test")) {
    console.error("REFUSED: use PostgreSQL and a database name ending _iam_security_test"); process.exit(2);
  }
  db = new SQL(url, { max: 20, idleTimeout: 5, connectionTimeout: 10 });
} catch {
  console.error("REFUSED: invalid test database configuration (details suppressed)"); process.exit(2);
}
function check(condition) { if (!condition) throw new Error("Integration assertion failed"); }
try {
  // Read-only compatibility/fixture checks. Owner prepares schema, function, grants,
  // user and public client in Supabase SQL Editor; this test never provisions them.
  const user = approvedUser, client = approvedClient, redirect = approvedRedirect;
  const [fixture] = await db`SELECT count(*)::int AS n FROM public.apps
    WHERE id=${client} AND client_type='public' AND app_secret IS NULL
      AND status='active' AND ${redirect}=ANY(redirect_uris)`;
  check(fixture.n === 1);
  const [identity] = await db`SELECT count(*)::int AS n FROM auth.users WHERE id=${user}::uuid`;
  check(identity.n === 1);
  const [contract] = await db`SELECT to_regprocedure('public.consume_oauth_code_v1(text,text,text,uuid,text,text,text)') IS NOT NULL AS present`;
  check(contract.present);
  const challenge = createHash("sha256").update(randomBytes(32)).digest("base64url");
  async function seed(expired = false) {
    const code = randomBytes(32).toString("hex");
    await db`INSERT INTO public.oauth_codes(code,client_id,user_id,redirect_uri,code_challenge,code_challenge_method,expires_at)
      VALUES (${code},${client},${user},${redirect},${challenge},'S256',clock_timestamp() + (${expired ? -60 : 60} * interval '1 second'))`;
    return code;
  }
  async function consume(code, override = {}) {
    const args = { client, redirect, user, challenge, type: "public", hash: null, ...override };
    return db.begin(async tx => {
      await tx`SET TRANSACTION ISOLATION LEVEL READ COMMITTED`;
      await tx`SET LOCAL ROLE service_role`;
      return tx`SELECT user_id FROM public.consume_oauth_code_v1(${code},${args.client},${args.redirect},${args.user},${args.challenge},${args.type},${args.hash})`;
    });
  }
  const code = await seed();
  const results = await Promise.all(Array.from({ length: 32 }, () => consume(code)));
  check(results.filter(rows => rows.length === 1).length === 1);
  check(results.reduce((sum, rows) => sum + rows.length, 0) === 1);
  check((await consume(code)).length === 0);
  check((await consume(await seed(true))).length === 0);
  const bound = await seed();
  for (const override of [{ client: "wrong-client" }, { redirect: "https://client.test/other" }, { user: randomUUID() }, { challenge: "A".repeat(43) }, { type: "confidential" }, { hash: "wrong" }]) check((await consume(bound,override)).length === 0);
  check((await consume(bound)).length === 1);
  const waiting = await seed();
  await db`UPDATE public.oauth_codes SET expires_at=clock_timestamp()+interval '2 seconds' WHERE code=${waiting}`;
  let acquired, release;
  const locked = new Promise(resolve => { acquired = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  let blockerFailed = false;
  const blocker = db.begin(async tx => { await tx`SELECT 1 FROM public.oauth_codes WHERE code=${waiting} FOR UPDATE`; acquired(); await gate; })
    .catch(() => { blockerFailed = true; acquired(); });
  await locked;
  const pending = consume(waiting).then(rows => ({ rows }), () => ({ failed: true }));
  let observedLock = false;
  try {
    for (let attempt = 0; attempt < 50; attempt++) {
      const [activity] = await db`SELECT count(*)::int AS n FROM pg_stat_activity
        WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%consume_oauth_code_v1%'`;
      if (activity.n > 0) { observedLock = true; break; }
      await Bun.sleep(20);
    }
    await Bun.sleep(2100);
  } finally { release(); await blocker; }
  const waited = await pending;
  check(!blockerFailed && observedLock && !waited.failed && waited.rows.length === 0);
  const [grants] = await db`SELECT
    has_function_privilege('anon','public.consume_oauth_code_v1(text,text,text,uuid,text,text,text)','EXECUTE') AS anonymous_execute,
    has_function_privilege('authenticated','public.consume_oauth_code_v1(text,text,text,uuid,text,text,text)','EXECUTE') AS user_execute,
    has_table_privilege('authenticated','public.oauth_codes','UPDATE') AS user_update,
    has_table_privilege('anon','public.apps','SELECT') AS anonymous_client_read`;
  check(!grants.anonymous_execute && !grants.user_execute && !grants.user_update && !grants.anonymous_client_read);
  console.log("PASS: owner-provisioned PostgreSQL contract; 32 concurrent exchanges, exactly one consumption; replay/expiry/binding/lock-expiry and grant checks passed");
  console.log("Synthetic code rows remain in the dedicated test database. Cleanup requires a separately approved owner action; no database is reset or deleted.");
} catch {
  console.error("FAIL: PostgreSQL integration test; details suppressed to avoid exposing parameter or row material. Use only the disposable database for diagnosis.");
  process.exitCode = 1;
} finally {
  try { await db.close(); } catch { console.error("FAIL: test database cleanup connection error (details suppressed)"); process.exitCode = 1; }
}
