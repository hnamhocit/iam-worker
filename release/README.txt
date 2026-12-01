Phase 1 — Release readiness (2026-12-01)

Scope: release evidence, executable acceptance scripts and operator commands only. No application refactor, manifest/version change, database write, publication, deployment, commit or push was performed in this phase. All publication and deployment commands below are PREPARED FOR A LATER AUTHORIZED RELEASE, NOT EXECUTED.

1. Verified expiry and revoked-account behavior

IAM Web and Worker both issue access JWTs with a default TTL of 3,600 seconds and reject issuance TTL <=0, fractional TTL or TTL >3,600. Issuer, audience, algorithm, signature, issued-at, expiration and not-before validation remain enforced. The local release/verify-expiry.mjs verifies real signing/verification in both runtimes using synthetic keys, including actual expiration of a short-lived token; it never prints the token/key. Current HTTP exchanges use the 3,600-second default, not an environment-configurable TTL.

Authorization codes and browser PKCE transactions last five minutes. Codes are consumed atomically by consume_oauth_code_v1; one successful consumption is required before signing. Both runtimes check the current Auth account before consumption and again before signing. Banned/deleted/anonymous/mismatched identities are denied; identity or permission outages fail closed. UserInfo also checks the current application and exact role scope on each request. A final check cannot eliminate a race with a subsequent account-state change; a final rejection can leave a code consumed.

VNTEZ Web/Console's sealed browser-session expiry is min(exchange-start + expires_in, JWT exp), with an additional defensive 24-hour cap on the issuer response. For current IAM JWTs this is at most one hour and can be shorter. It is checked before and after live IAM UserInfo verification. Expiry never slides on profile reads; no refresh token is issued by this IAM flow. Cookies are host-only, HttpOnly, SameSite=Lax, Secure in production. The browser OAuth transaction lasts 300 seconds and is consumed once.

IAM Web's own Supabase SSO session is DISTINCT from these IAM access JWTs and VNTEZ cookies. Its refresh/expiry policy comes from Supabase Auth/SSR and project settings; there is no one-hour application override proving the SSO session ends with an IAM access token. Existing SSO cookies can refresh independently. Confirm the project's actual Auth JWT/session settings during release acceptance. Worker OAuth is stateless with respect to browser sessions and redirects consent to IAM Web; do not treat the legacy Worker /auth callback placeholders as the release session implementation.

The hardened browser SDK caches accessToken/user plus expiresAt, expires it on reads and uses five-minute PKCE transactions. AniVFX uses this public SDK but currently declares ^0.1.1; its published dependency MUST be replaced by the reviewed 0.2.0 artifact. Its Zustand store separately persists user/token/UI auth state and invokes checkAuth on account-component mount; it does not continuously introspect a live account. Cached browser/UI state is not trusted authorization or evidence of current account validity. Do not interpret a persisted isAuthenticated flag as server permission.

Targeted checks executed in this phase:
- Real expiry verification: default/max 3,600 seconds, bad TTL rejection and expired-token rejection PASS in both runtimes.
- Worker JWT/scope/UserInfo subset: 15 passed, zero failed.
- Web JWT/scope/UserInfo subset: 15 passed, zero failed.
- VNTEZ session-security: 12 passed, zero failed.
- SDK browser suite: 5 passed, zero failed.
- Total targeted tests: 47 passed; plus the real-expiry script passed for both runtimes.
- Integration/grants scripts pass syntax checks; prepare mode and the consumption approval guard were checked locally. Live acceptance was NOT run. The preceding Phase 1C.5 report retains its full 127-test/build/typecheck/Wrangler results; they were not unnecessarily repeated here.

2. Accepted-deferment decision required: individual revocation

Account blocking is not individual token/session revocation. IAM logout, local cookie deletion, Supabase signout, password change or credential rotation does not individually revoke an already-issued IAM JWT. There is no persisted per-token denylist/session linkage in this implementation. Previously issued tokens can survive until exp (up to one hour after issuance) if the account remains active. A temporarily banned account may regain use of an old unexpired token when the ban expires. Client-secret rotation prevents future client authentication; it does not revoke existing access JWTs.

UserInfo and VNTEZ's server session reads observe current account bans/deletions, app disablement and current trusted permissions. A resource that validates only JWT cryptography does not observe those changes until expiry or signing-key invalidation. Signing-key rotation is broad invalidation and requires coordinated handling of BOTH runtime keys and any external verifier caches; it is not selective logout. Browser localStorage is JavaScript-readable and must never contain a confidential client secret; XSS can expose SPA bearer tokens.

Supabase administrative sessions also retain an unexpired-access-JWT window after signout unless an additional trusted live session check is made. Current IAM management checks the live account and global DB role, but does not prove the upstream session is still active. Supabase documents this distinction:
https://supabase.com/docs/reference/javascript/auth-signout
https://supabase.com/docs/guides/auth/sessions

Release decision: immediate individual token/session revocation is explicitly deferred. Security/product owner must accept the residual window and define which sensitive resources MUST call live UserInfo/permission checks. If immediate session logout/revocation is mandatory for this release, this remains a security blocker; do not describe this implementation as providing it. No new revocation tables, claims, services or features were introduced.

3. Executable integration acceptance

Files: integration.mjs (Node >=20.9), grants-check.mjs (Bun), integration.example.json, verify-expiry.mjs (Bun; both checkouts present).

Use owner-provisioned staging identities, applications, registered redirects and exact scoped role/grant fixtures. Config/example placeholders are NOT production configuration. Nothing here creates fixtures, changes a database, bans/deletes an account or installs SQL. Live OAuth consumption naturally marks codes used; that mode is for a separately authorized staging run, never this preparation task or production.

Copy the example to a private local config, replace runtime URLs, the shared canonical issuer, registered redirect URIs, expected role/grant arrays, and environment variable NAMES. Keep secrets/tokens only in the operator environment or protected local fixture files. Do not use shell tracing, echo environment variables or put tokens/codes in command-line arguments. Both runtimes must use the same staging database and issuer/key contract. The public/confidential expected permissions must be nonempty and different, so isolation is not a vacuous test with two empty profiles.

Read-only commands (safe for pre-provisioned fixtures; not executed against a live database here):
  node release/integration.mjs public /secure/integration.json
  bun release/grants-check.mjs

Environment names used by example config:
  IAM_TEST_USER_ID
  IAM_TEST_SUPABASE_URL
  IAM_TEST_PUBLISHABLE_KEY
  IAM_TEST_AUTHENTICATED_JWT     (normal authenticated fixture, not service_role)
  IAM_TEST_DISABLED_REMOTE_APP_ID
  IAM_RELEASE_DATABASE_URL      (only grants-check; provide an owner-approved read-only connection)

public mode uses GET only: safe apps metadata succeeds; restricted wildcard/internal reads fail for anon/authenticated; authenticated own-role SELECT returns only the fixture user's rows; blog/posts/comments/docs/legal are readable; disabled remote configs are not returned. Include an existing disabled remote-config fixture. Empty public tables prove access, not content fidelity: separately compare an expected known post/doc/legal item during the browser smoke test.

grants-check starts a READ ONLY transaction and verifies exact RPC execution privileges, apps column grants, protected tables/sequences, own-role SELECT privilege, public read-only grants, app-request INSERT columns and RLS enablement. It cannot prove row-policy semantics alone; public mode supplies row-level assertions. It only queries existing catalogue objects and never provisions a schema. A failure stops acceptance; do not repair permissions from the runner.

Prepared staging OAuth procedure (operator authorization required before consumption):
  umask 077
  node release/integration.mjs prepare /secure/integration.json /secure/oauth-fixtures.json

Open each authorizeUrl from the private file locally. Log in as the designated fixture user and approve BOTH public S256 and confidential S256 flows through each runtime. Use an ALREADY REGISTERED staging callback capture endpoint that records the redirect without redeeming the code; normal AniVFX/VNTEZ callbacks redeem codes themselves and are unsuitable for this capture. Put each full callback URL into its corresponding callbackUrl field; do not paste them into shared logs or shell arguments. Codes expire after five minutes, so run promptly with fresh flows. The private file is mode 600 and must remain local. The runner does not capture browser cookies, automate credentials or register redirects.

Then, only for the later approved staging run:
  IAM_INTEGRATION_ALLOW_CODE_CONSUMPTION=approved-staging-fixtures node release/integration.mjs exchange /secure/integration.json /secure/oauth-fixtures.json

For each fresh flow this checks wrong credentials (public Basic also rejected), unregistered redirect, wrong verifier, sixteen simultaneous token requests split across BOTH runtimes, exactly one successful response, replay rejection, token TTL/issuer/audience, identical exact scoped grants on both UserInfo endpoints and cross-app audience rejection. Confidential calls use client_secret_basic plus S256; the secret is never included in a URL or logged. It also proves the invalid attempts did not consume the valid code. The private output retains the winning token only for local inspection; no token is printed.

Banned/deleted acceptance must establish the SAME token worked BEFORE account revocation, otherwise an expired/bogus token could create a false pass. Prepare two disposable active staging identities, issue valid tokens using the normal consent flow, and put them in IAM_TEST_BANNED_ACCESS_TOKEN / IAM_TEST_DELETED_ACCESS_TOKEN. Set IAM_TEST_BANNED_USER_ID / IAM_TEST_DELETED_USER_ID. Then:
  node release/integration.mjs identities-baseline /secure/integration.json /secure/revocation-baseline.json

The owner then bans one and deletes the other via an independently authorized staging operation, outside this runner. No such operation was executed in this phase. Before token expiry, run:
  node release/integration.mjs identities /secure/integration.json /secure/revocation-baseline.json

Both endpoints must now reject the same previously accepted, unexpired tokens with 401. The private baseline contains token fingerprints, not raw token values. Also confirm banned/deleted accounts cannot obtain new consent codes and a previously issued fresh unconsumed code cannot mint a token. Existing local regressions cover this issuance/exchange denial; perform the live browser/code checks only with separately authorized disposable fixtures. Simulate trusted lookup outages in controlled staging and expect 503, never cached privileges.

Record only pass/fail, runtime label, status/count assertions and approved fixture references. Do not record JWTs, codes, verifier values, client credentials or full callback URLs. Grant and concurrency tests need dedicated fixture access; absent fixtures are an uncompleted acceptance gate, not a pass.

4. Exact SDK publication target and package

Publish @vntez/sdk@0.2.0. npm registry currently contains 0.0.0-stage, 0.1.0 and 0.1.1, with latest=0.1.1. Version 0.2.0 was unused at preparation time; recheck before publishing. The existing published 0.1.1 has only the root export, whereas the reviewed source adds ./server and hardens browser behavior. A pre-1.0 minor version distinguishes this contract. Never attempt to overwrite 0.1.1. The checked-in LOCAL manifest still says 0.1.1; it was intentionally not bumped during preparation.

Observed npm pack --dry-run --json --ignore-scripts: 15 files, 87,214 unpacked bytes, zero production dependencies. Exact observed file list and export map are in sdk-package-review.json. Includes LICENSE, README.md, package.json, CJS/ESM browser and server bundles, both declaration formats, shared chunks/declarations and dist/index.global.js. No .env, source/test fixtures, credentials, node_modules or lockfile is in the observed package. Generated chunk hashes/sizes may change on rebuilding; review the freshly packed 0.2.0 manifest rather than relying on an old checksum.

Exports to retain:
  @vntez/sdk        import dist/index.mjs + dist/index.d.mts; require dist/index.js + dist/index.d.ts
  @vntez/sdk/server import dist/server.mjs + dist/server.d.mts; require dist/server.js + dist/server.d.ts
  ./server browser condition is null (server authentication cannot resolve in browser bundles).
  dist/index.global.js is the included browser IIFE asset; it is not a Node package subpath export.
Node minimum for SDK is >=18; release/build hosts for the Next applications must satisfy Next's >=20.9 requirement. Use an operationally supported Node LTS compatible with the locked toolchain.

Publication commands, prepared only; they do not commit, tag or push:
  cd /home/hnamhocit/Workspace/lib/vntez-sdk
  npm view @vntez/sdk versions --json --registry=https://registry.npmjs.org/
  # Stop if 0.2.0 is present, registry lookup fails, or ownership/2FA is not verified.
  npm pkg set version=0.2.0
  bun install --lockfile-only --ignore-scripts
  bun run typecheck
  bun run test
  mkdir -p /tmp/vntez-sdk-release-0.2.0
  npm pack --dry-run --json --ignore-scripts
  npm pack --ignore-scripts --pack-destination /tmp/vntez-sdk-release-0.2.0
  tar -tzf /tmp/vntez-sdk-release-0.2.0/vntez-sdk-0.2.0.tgz
  # Review version, files, exports, no credentials, browser exclusion and package smoke tests BEFORE publication.
  npm publish /tmp/vntez-sdk-release-0.2.0/vntez-sdk-0.2.0.tgz --access public --tag latest --ignore-scripts --registry=https://registry.npmjs.org/
  npm view @vntez/sdk@0.2.0 version exports dist.integrity --json --registry=https://registry.npmjs.org/

Authenticate using npm's secure interactive/approved CI flow and scope-owner rights; do not put tokens or OTP values in scripts/history. --ignore-scripts on publication uploads the already-tested tarball without a second build. Versioning uses npm pkg set specifically to avoid automatic git commits/tags. Never downgrade the manifest/pack an older public-only artifact if the server export check fails.

5. Replace local file: dependencies AFTER 0.2.0 publication

Prepared commands, not executed:
  cd /home/hnamhocit/Workspace/frontend/vntez
  bun add --exact @vntez/sdk@0.2.0
  (cd packages/auth && bun add --exact @vntez/sdk@0.2.0)
  (cd apps/web && bun add --exact @vntez/sdk@0.2.0)
  (cd apps/console && bun add --exact @vntez/sdk@0.2.0)
  bun install --frozen-lockfile
  rg -n '"@vntez/sdk".*file:' package.json packages/auth/package.json apps/web/package.json apps/console/package.json
  # Expected rg result: no matches (exit 1). Any match blocks remote deployment.
  bun run typecheck
  bun run build

  cd /home/hnamhocit/Workspace/frontend/ani-vfx
  bun add --exact @vntez/sdk@0.2.0
  bun install --frozen-lockfile
  bunx tsc --noEmit
  bun run test:player
  bun run build

Root VNTEZ, packages/auth, apps/web and apps/console each currently reference the sibling SDK via file:. All FOUR must be replaced and bun.lock updated; changing only the root is insufficient. AniVFX currently uses ^0.1.1; that range does NOT admit 0.2.0, so it must be changed explicitly. Do not rely on an existing node_modules symlink/cache. Test the actual registry tarball, both ./server Node imports and browser import exclusion after replacement. The current application source contains no additional SDK dependency in IAM Web or IAM Worker.

6. Deployment environment checklist (values supplied privately by operator)

Common gates:
- Exact reviewed SDK artifact/version in registry and consumer lockfiles; no SDK file: dependencies or local sibling paths in deploy artifacts.
- Matching Supabase project and canonical VNTEZ_JWT_ISSUER in both IAM runtimes. Preserve the currently selected signing algorithm and corresponding keys; configure either explicit >=32-byte HS256 secret or matching >=2048-bit RS256 key pair, not an accidental mixed configuration.
- Both runtimes can perform service-role Auth and trusted permission reads; missing trusted configuration must fail closed. Never use a publishable/anon key as an admin fallback.
- Production HTTPS origins and exact already-registered callbacks. No wildcard redirects, browser client secrets, broad grants or database changes to make a smoke test pass. Preserve ani-vfx public/NULL secret, vntez confidential/versioned hash and non-OAuth NULL client_type applications.
- Server secrets must never use NEXT_PUBLIC_ names, appear in logged CLI arguments, be copied into public snapshots, or enter npm/browser bundles. Set production AND separately isolated preview/staging scopes intentionally.
- Freeze/review the currently uncommitted source artifact before an operator release; these preparation commands do not commit or push it.

IAM Web (Next 16.4.5):
  Public: NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY, NEXT_PUBLIC_SITE_URL, NEXT_PUBLIC_IAM_ALLOWED_RETURN_URLS (JSON array of exact allowed returns, if needed).
  Private: SUPABASE_SERVICE_ROLE_KEY; VNTEZ_JWT_ISSUER; selected VNTEZ_JWT_SECRET OR VNTEZ_JWT_PRIVATE_KEY/VNTEZ_JWT_PUBLIC_KEY.
  Check Supabase Auth site/redirect allowlist for IAM Web /auth/callback and the existing providers. Check actual Supabase SSO expiry policy separately from IAM access TTL. Review domain sharing in lib/supabase/domains.ts: configured .vntez.cloud/.vntez.com/.povixa.cloud use shared Supabase SSO cookies; Vercel hosts are host-only. Do not assume these SSO cookies are the VNTEZ app's sealed session cookies.

IAM Worker (wrangler.jsonc, worker name iam):
  Non-secret vars: ENVIRONMENT=production, NEXT_PUBLIC_SITE_URL=worker public origin, NEXT_PUBLIC_WEB_URL=IAM Web consent origin, VNTEZ_JWT_ISSUER=the SAME canonical issuer as Web, NEXT_PUBLIC_SUPABASE_URL, ALLOWED_ORIGINS; NEXT_PUBLIC_IAM_ALLOWED_RETURN_URLS if needed.
  Secrets: SUPABASE_SERVICE_ROLE_KEY and selected signing key material. Set secrets with interactive wrangler secret put, never inline values. Check allowed production origins deliberately; existing public discovery/token/UserInfo CORS behavior remains unchanged and management still requires verified global authorization.
  NEXT_PUBLIC_VNTEZ_IAM_URL / NEXT_PUBLIC_VNTEZ_CLIENT_ID / NEXT_PUBLIC_VNTEZ_REDIRECT_URI / VNTEZ_CLIENT_SECRET / optional OAUTH_CACHE apply only if the legacy Worker-as-client /auth routes are intentionally used. Do not enable or rely on the placeholder session path as part of this release.

VNTEZ Web AND Console, separately per Vercel project:
  Public: NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY; NEXT_PUBLIC_VNTEZ_IAM_URL if client docs/links need it; NEXT_PUBLIC_VNTEZ_CLIENT_ID=vntez if used; canonical NEXT_PUBLIC_SITE_URL where used.
  Private: SUPABASE_SERVICE_ROLE_KEY, VNTEZ_IAM_URL, VNTEZ_CLIENT_ID=vntez, VNTEZ_CLIENT_TYPE=confidential, VNTEZ_CLIENT_SECRET (raw deployment credential matching the DB hash), SESSION_ENCRYPTION_KEY (64 hex chars, independently managed per host).
  Console private: APP_METADATA_ENCRYPTION_KEY (64 hex chars), R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME; R2_ENDPOINT/R2_UPLOAD_WORKER_URL if customized.
  Web optional public routing: NEXT_PUBLIC_DOCS_URL, NEXT_PUBLIC_LEGAL_URL. Console: NEXT_PUBLIC_PORTAL_URL or NEXT_PUBLIC_WEB_URL; NEXT_PUBLIC_DOCS_URL as needed.
  Callback is computed from the request's origin as /auth/callback; BOTH exact production callbacks must already be registered for vntez. Preview hosts are separate registrations/fixtures, not wildcard production redirects.
  Leave COOKIE_DOMAIN unset for new host-only app sessions; it only clears legacy shared cookies. Distinct hosts isolate cookies; localhost ports alone do not. Turbo's declared globalPassThroughEnv must remain intact. Ensure production and preview scopes receive their own confidential credential and encryption keys.

AniVFX (Next 16.4.6):
  Public identity is hardcoded in current source: appId=ani-vfx and iamUrl=https://vntez-iam.vercel.app. There is NO runtime env switch for that issuer. Verify these actual source values match the intended release; setting VNTEZ_IAM_URL alone will not change AniVFX.
  Production callback: exact https://<AniVFX production host>/callback, already registered for public ani-vfx. Public clients MUST use no client secret. Do not configure SUPABASE_SERVICE_ROLE_KEY, VNTEZ_CLIENT_SECRET or signing keys in this SPA/browser configuration.
  NEXT_PUBLIC_SITE_URL must be its canonical HTTPS site origin (avoids relying on a Vercel system variable in prebuilt artifacts); optional CONSUMET_API_URL is server-side streaming infrastructure, unrelated to IAM credentials. Its current uploadUrl is also hardcoded; preserve/review the existing host separately, not by inventing IAM env variables.
  Browser smoke: fresh login, callback/state, profile, expiry-on-read, logout and no client-secret request header/body. Cached UI login state does not authorize privileged operations.

7. Exact deployment commands (prepared, NOT executed)

There are no .vercel/project.json links in these checkouts. The actual organization/project IDs cannot be inferred from public hostnames. Operator must provide existing VERCEL_ORG_ID, IAM_WEB_VERCEL_PROJECT_ID, VNTEZ_WEB_VERCEL_PROJECT_ID, VNTEZ_CONSOLE_VERCEL_PROJECT_ID and ANIVFX_VERCEL_PROJECT_ID from the intended projects. Commands intentionally require them instead of guessing names or creating projects. Use an authenticated, approved Vercel CLI; verify its version and the project mapping first.

Vercel project settings before these commands:
- IAM Web: root '.', Next framework, install bun install --frozen-lockfile, build bun run build (or the previously validated next build --webpack override when the build environment requires it).
- VNTEZ Web: repository root is the WHOLE vntez monorepo; Project Root Directory apps/web; include files outside root; install at the workspace root with its lockfile; build the selected web workspace. Console uses apps/console equivalently. Keep @workspace/auth and @workspace/ui in the uploaded source; do not upload only the app subdirectory.
- AniVFX: root '.', install bun install --frozen-lockfile, build bun run build. Its CSS loader is configured for Turbopack; do not assume the IAM/Web webpack workaround is a validated AniVFX build override.
- Preserve framework output defaults. For local prebuilt builds, set NEXT_PUBLIC_SITE_URL explicitly; Vercel system environment values are not all available in prebuilt mode.

Run these blocks only after acceptance and later deployment authorization. They build the full current filesystem, including uncommitted changes; no implicit commit/push is involved.

IAM Web:
  cd /home/hnamhocit/Workspace/workers/iam-web
  export VERCEL_ORG_ID="${VERCEL_ORG_ID:?set existing Vercel organization ID}"
  export VERCEL_PROJECT_ID="${IAM_WEB_VERCEL_PROJECT_ID:?set existing IAM Web project ID}"
  vercel pull --yes --environment=production
  vercel build --prod
  vercel deploy --prebuilt --prod

IAM Worker:
  cd /home/hnamhocit/Workspace/workers/iam
  bun install --frozen-lockfile
  bun run typecheck
  bunx wrangler secret put SUPABASE_SERVICE_ROLE_KEY
  # For existing HS256 configuration:
  bunx wrangler secret put VNTEZ_JWT_SECRET
  # OR for existing RS256 configuration, instead of HS256:
  # bunx wrangler secret put VNTEZ_JWT_PRIVATE_KEY
  # bunx wrangler secret put VNTEZ_JWT_PUBLIC_KEY
  bunx wrangler deploy --dry-run --outdir /tmp/iam-release-worker
  bunx wrangler deploy

Select only the existing signing branch. Secret provisioning and wrangler deploy are remote mutations reserved for the later authorized release. Review wrangler.jsonc vars before executing; wrangler deploy uses its top-level production configuration, not an invented --env production section. Do not rotate signing/client/session keys accidentally during deployment.

VNTEZ Web (from monorepo root; Vercel project Root Directory apps/web):
  cd /home/hnamhocit/Workspace/frontend/vntez
  export VERCEL_ORG_ID="${VERCEL_ORG_ID:?set existing Vercel organization ID}"
  export VERCEL_PROJECT_ID="${VNTEZ_WEB_VERCEL_PROJECT_ID:?set existing VNTEZ Web project ID}"
  vercel pull --yes --environment=production
  vercel build --prod
  vercel deploy --prebuilt --prod

VNTEZ Console (same upload root; project Root Directory apps/console):
  cd /home/hnamhocit/Workspace/frontend/vntez
  export VERCEL_ORG_ID="${VERCEL_ORG_ID:?set existing Vercel organization ID}"
  export VERCEL_PROJECT_ID="${VNTEZ_CONSOLE_VERCEL_PROJECT_ID:?set existing Console project ID}"
  vercel pull --yes --environment=production
  vercel build --prod
  vercel deploy --prebuilt --prod

AniVFX:
  cd /home/hnamhocit/Workspace/frontend/ani-vfx
  export VERCEL_ORG_ID="${VERCEL_ORG_ID:?set existing Vercel organization ID}"
  export VERCEL_PROJECT_ID="${ANIVFX_VERCEL_PROJECT_ID:?set existing AniVFX project ID}"
  vercel pull --yes --environment=production
  vercel build --prod
  vercel deploy --prebuilt --prod

For each project always pull its production settings, then build, then deploy that project's fresh output. Switching project IDs without rebuilding can upload another app's output or wrong environment. Keep pulled .vercel environment files local and excluded from git/artifacts. Do not print them. Environment values already embedded in NEXT_PUBLIC_ bundles require a rebuild after changes.

Suggested rollout: validate owner-provisioned staging first; publish/verify SDK; replace all consumer pins and build actual registry artifacts; coordinate IAM Web/Worker issuer+keys and deploy those runtimes; then Web, Console and AniVFX; run post-release read-only smoke checks. No database changes are a step in this rollout. Preserve previous reviewed artifact/version metadata for rollback; a rollback to old email-fallback/token/permission code is NOT an acceptable security rollback.

8. Remaining mandatory release gates

- Executed live staging acceptance evidence is missing: both OAuth client modes, invalid credentials/redirects, one-winner cross-runtime atomic consumption, replay, exact cross-app permission sets, ban/deletion propagation and database grant/RLS assertions. Mock tests do not substitute for this evidence.
- Security-owner acceptance of deferred individual token/session revocation and resource-boundary enforcement is required. If immediate revocation is a mandatory release criterion, release remains blocked until that requirement is addressed; no refactor is proposed in this preparation.
- Verified SDK 0.2.0 publication, registry tarball/export checks, replacement of all four local file: dependencies and AniVFX's old ^0.1.1 range, and clean builds/smoke tests against that published artifact are required. Current source version 0.1.1 must not be accidentally republished or bundled as the old server-less registry package.
- Confirm production IDs/domains, exact registered callbacks, issuer/key parity, confidential deployment credential, server-only secrets, encryption keys, Auth session settings and the patched Next artifact. Missing configuration or wrongly scoped role definitions must not be bypassed to get a green deployment.
- Desktop persistence and automated approval are intentionally disabled. Blog counter atomicity and instantaneous browser UI profile freshness are deferred; they are not reasons to add features during release preparation. Never claim a stale SPA profile grants server access.

Reference commands were checked against:
https://docs.npmjs.com/cli/v11/commands/npm-publish/
https://docs.npmjs.com/cli/v11/commands/npm-pkg/
https://vercel.com/docs/cli/pull
https://vercel.com/docs/cli/build
https://vercel.com/docs/cli/deploy
https://vercel.com/docs/monorepos/turborepo
https://developers.cloudflare.com/workers/wrangler/commands/
