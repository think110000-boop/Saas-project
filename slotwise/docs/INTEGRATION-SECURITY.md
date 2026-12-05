# Integration secret isolation and Arcjet rollout

## Security contract

- All provider credentials are read only in server-only modules. Never return a raw secret, token, webhook signing secret, connection string, or environment value to a client.
- `/api/integrations/status?account=<organization UUID>` requires a verified Supabase session and the `owner` membership in that exact organization. It returns only configured flags, fixed masks (`••••••••`), mode labels, Shopify shop domain/scopes and non-secret connection status, plus the tenant's billing plan/status. It never returns Stripe customer/subscription IDs or Shopify tokens.
- Missing sessions, non-owner members, malformed account IDs, Arcjet denials, and suspicious traffic receive no tenant integration metadata. The response uses `not_authorized_for_account` to avoid account enumeration.
- Status responses are private and non-cacheable.
- Preview never falls back to unsuffixed production Supabase or provider credentials.

## Demo access model — no platform administrators

- There is no platform-admin account, admin dashboard, admin invitation flow, or admin API role for end users.
- Sign-up creates an ordinary authenticated user. A user can create a store and becomes its tenant-scoped store owner; that authority applies only to the exact store they created and does not grant access to another user's store or to Vercel, Supabase, Stripe, Shopify, GitHub, or platform configuration.
- The database migration `0008_demo_no_admin.sql` demotes every legacy admin/staff membership to customer, clears legacy staff assignments, removes team/staff projections, and adds a database CHECK constraint that permits only `owner` and `customer` membership values. The constraint also applies to service-role writes, so no application or webhook can create an admin/staff membership.
- Store-owner capabilities are limited to managing that owner's own catalog, bookings, orders, Shopify connection and plan checkout. Payment state and subscription entitlements remain controlled by verified Stripe webhooks and server-side checks.
- The Vercel project owner and provider account owners remain infrastructure control-plane principals. They are not application users and cannot be eliminated by application code; protect those external accounts with MFA, least-privilege team membership and restricted secret access. Never give end users Vercel or provider dashboard access.

## Arcjet

Create two separate Arcjet sites in the Arcjet Console:

1. A Preview/Sandbox site key stored as `ARCJET_KEY_SANDBOX`.
2. A Production site key stored as `ARCJET_KEY_LIVE`.

Arcjet runs before Supabase session refresh in Next middleware. It applies Shield, bot detection, and a per-IP 180 requests / 60 seconds limit. Verified search engines and uptime monitors are allowlisted; other detected bots are denied. Stripe and Shopify webhook routes use a separate Arcjet profile with Shield and a 90 requests / 60 seconds IP limit, but no browser-bot rule because providers deliver signed webhook requests.

The tenant integration-status endpoint adds a second 30 requests / 60 seconds account limit after the signed-in owner/admin and tenant membership have been verified. Mimi receives a 30 requests / 60 seconds per-user burst limit and local sensitive-information screening before its server-side quota reservation. Each request reserves the global/user/IP budget before invoking Meta Llama Prompt Guard 2 86M, which screens the current and most recent prior user turn before the primary Groq model. The global Mimi quota is capped at 10 requests/minute to stay within the classifier's published 30 RPM limit even when two turns are screened. Account/user identifiers are SHA-256 pseudonymized before being used as Arcjet rate-limit characteristics. The built-in Arcjet detector blocks email addresses, phone numbers, IP addresses and payment-card numbers locally; the prompt body is not sent to Arcjet for this check. A separate local pattern guard also blocks common API keys, access tokens and private-key headers before any Groq request.

Production and Preview fail closed with HTTP 503 if the appropriate Arcjet key is missing or Arcjet cannot make a decision. Do not deploy until both environment-specific keys are configured.

Arcjet request protection sends request metadata (including IP address, headers, host/path/query and the hashed custom rate-limit characteristic) to Arcjet for decisions. Mimi's sensitive-information scan is local and does not send prompt text to Arcjet. Prompt text is sent to Groq for the primary completion and to the Groq-hosted Prompt Guard 2 classifier; no prompt text is sent to Arcjet.

## Vercel environment mapping

The project now has:

- `INTEGRATION_MODE=sandbox` for Preview.
- `INTEGRATION_MODE=live` for Production.

Set the following variables separately for Preview and Production. Do not copy live credentials into Preview.

| Variable family | Preview | Production |
|---|---|---|
| Arcjet | `ARCJET_KEY_SANDBOX` | `ARCJET_KEY_LIVE` |
| Supabase | `NEXT_PUBLIC_SUPABASE_URL_SANDBOX`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_SANDBOX`, `SUPABASE_SECRET_KEY_SANDBOX` | `NEXT_PUBLIC_SUPABASE_URL_LIVE`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_LIVE`, `SUPABASE_SECRET_KEY_LIVE` |
| Stripe | `STRIPE_SECRET_KEY_SANDBOX`, `STRIPE_WEBHOOK_SECRET_SANDBOX`, `STRIPE_PRICE_PRO_SANDBOX`, `STRIPE_PRICE_ENTERPRISE_SANDBOX` | `STRIPE_SECRET_KEY_LIVE`, `STRIPE_WEBHOOK_SECRET_LIVE`, `STRIPE_PRICE_PRO_LIVE`, `STRIPE_PRICE_ENTERPRISE_LIVE` |
| Shopify | `SHOPIFY_API_KEY_SANDBOX`, `SHOPIFY_API_SECRET_SANDBOX`, `SHOPIFY_TOKEN_ENCRYPTION_KEY_SANDBOX` | `SHOPIFY_API_KEY_LIVE`, `SHOPIFY_API_SECRET_LIVE`, `SHOPIFY_TOKEN_ENCRYPTION_KEY_LIVE` |
| Groq | `GROQ_API_KEY_SANDBOX` | `GROQ_API_KEY_LIVE` |

The existing unsuffixed Supabase variables are accepted only as a temporary Production/Live fallback. They are never read in Preview. Remove the fallback after the Live-suffixed values have been populated and verified.

The existing unsuffixed `STRIPE_SECRET_KEY` and `GROQ_API_KEY` variables are deliberately ignored by the new code. Keep them only until the old production deployment is retired; after the coordinated cutover and validation, rotate/revoke them and remove the legacy variables. Do not copy those same keys into both environment modes.

Generate each Shopify encryption key independently using `openssl rand -base64 32`. Keep the keys in a password manager or secret manager, not in Git.

Arcjet's cloud prompt-injection detector remains disabled because it would send prompt text to Arcjet. Prompt-injection screening is instead performed by Groq-hosted Meta Llama Prompt Guard 2 86M, using the same environment-specific Groq key already required for Mimi. The classifier fails closed on errors, timeouts, unknown labels, or provider rate limits. Review `docs/MIMI_PROMPT_INJECTION.md` for the complete data flow and known limitations.

## Provider blast-radius controls

### Stripe
- Use a separate Stripe test account/key and live account/key.
- The application accepts only restricted API keys (`rk_test_` / `rk_live_`); standard `sk_` keys are rejected.
- Grant only the endpoint permissions needed by the current code paths: Checkout Sessions create/retrieve/expire, Payment Intents read, Refunds create, Subscriptions read/write, Customers read/write where Checkout creates a customer, and Prices read.
- Use a distinct webhook signing secret for each mode and endpoint.
- Keep the demo storefront behind `STRIPE_MOCK_CHECKOUT_ENABLED=true` and ensure it is only enabled in Preview/Sandbox.

### Shopify
- Create a separate Shopify development app for Preview and production app for Live.
- Use separate OAuth client credentials and independent token-encryption keys.
- Keep OAuth scopes read-only and only add a scope when a feature requires it.
- Never share encrypted token rows between sandbox and production databases.

### Groq
- Use separate Groq projects/keys. Set the Sandbox key's provider-side spend/rate limits as low as the provider permits.
- The app also caps individual prompts/history, response tokens and account/IP request rates. These application limits complement, but do not replace, provider-side spend controls.

### Supabase
- Create a separate Supabase project for Preview. Do not point Preview to the Production project.
- Apply reviewed migrations to the Preview project first, test there, then apply them to Production during a coordinated release.
- The application refuses to fall back to Production Supabase URL/publishable/service keys in Preview.

## Secret rotation and incident response

1. Create a replacement key in the provider console with the same or narrower permissions.
2. Add it to the correct Vercel target only; never paste it into chat, GitHub, issue comments, or logs.
3. Redeploy that target and verify its integration status endpoint reports configured without exposing the value.
4. Revoke the old key after successful verification.
5. If a secret is suspected exposed, revoke it immediately; do not rely on masking or redeployment alone.

## Current rollout blocker

The repository code and Vercel mode selectors do not create provider credentials. Before the Preview app can be used, create a separate Supabase Sandbox project and configure its three sandbox variables, plus the Arcjet Sandbox key and sandbox provider keys. Before Production is redeployed with this code, add the Arcjet Live key and the new Live Stripe/Groq credentials; the existing unsuffixed Stripe/Groq keys are deliberately not used as a fallback.


## Login, signup and session protection

- Email/password login and signup require a Cloudflare Turnstile token passed to Supabase Auth. Supabase verifies the token itself, protecting the Auth endpoints even when called directly instead of through Slotwise. Set SUPABASE_AUTH_CAPTCHA_ENABLED=true only after enabling Supabase Auth CAPTCHA and configuring the Turnstile secret in the Supabase dashboard. Missing app configuration or tokens fail closed. Google OAuth initiation is separately verified server-side because the OAuth SDK flow does not accept Supabase's captchaToken parameter.
- Add NEXT_PUBLIC_TURNSTILE_SITE_KEY to Vercel as a public site key. In each Supabase project's Auth > Bot and Abuse Protection settings, enable CAPTCHA, select Cloudflare Turnstile and enter the Turnstile secret. Set SUPABASE_AUTH_CAPTCHA_ENABLED=true in that environment only after saving the Supabase setting. Also add TURNSTILE_SECRET_KEY as a server-only Vercel secret for Google OAuth initiation. Never expose or commit the secret key. Configure the Turnstile widget's allowed hostnames for local, Preview and Production.
- Arcjet applies Shield, bot detection and a strict 10 requests / 60 seconds IP limit to the login route, in addition to the global application limit.
- The Slotwise server-action login flow tracks attempts using HMAC-hashed email identifiers. Three consecutive invalid-credential responses within 15 minutes trigger a 15-minute temporary lockout; CAPTCHA failures, rate limits and provider outages do not count. A successful login clears the counter. The lockout table is inaccessible to browser roles; only server-side service-role RPCs can read or change it. A Supabase migration `0007_auth_login_lockout.sql` must be applied before activating this code. Important boundary: Supabase Auth endpoints are public by design, so a caller who bypasses Slotwise can bypass this custom per-email counter. Supabase's own Turnstile CAPTCHA and native IP-based Auth rate limits protect those direct requests. The exact three-attempt per-email policy applies to the Slotwise server-action path, not arbitrary direct Supabase Auth API calls.
- Sign-up passwords must be at least 12 characters (maximum 72 bytes/characters accepted by the current validation). Email verification must be enabled in Supabase Auth settings; the app does not treat an unverified signup as an authenticated session.
- Supabase SSR sessions are stored in HttpOnly, Secure (Production), SameSite=Lax cookies. The server calls Supabase `auth.getUser()` to validate the current user rather than trusting decoded client JWT claims. Do not put secrets or sensitive profile data in JWT custom claims.
- In Supabase Auth settings, keep refresh-token rotation enabled, keep reuse detection enabled, and set access-token lifetime to 3600 seconds (or lower if the product's refresh behavior is tested). Enable email confirmations and configure the email redirect allow-list to the exact application domains. These are provider-dashboard controls and must be checked in both Preview and Production projects.
- Middleware adds HSTS in Production, nosniff, frame denial, a restrictive CSP and a Permissions-Policy. Turnstile's script/frame/connect origins are explicitly allow-listed.
- The database migration is intentionally not applied automatically by this PR. Apply it to the isolated Preview database first, validate lockout and recovery behavior, then apply it to Production during the coordinated release after the prerequisite security migrations.


## Secret-safe logging and leak prevention

- Application source must not use `console`, ad-hoc `logger` calls, `process.stdout/stderr`, or debug logging. Do not log request bodies, headers, cookies, authorization values, environment variables, provider responses, webhook payloads, user prompts, tokens, API keys, exception messages, or stack traces.
- API handlers return fixed, generic error messages and status codes. Never pass raw provider/database errors, upstream response bodies, or exception objects to a browser.
- Credentials are read only by server-side helpers in `src/lib/integration-secrets.ts`; keep secret-bearing modules server-only. Public status responses may expose only a masked presence indicator, never a value or prefix.
- `scripts/security-audit.mjs` runs in CI. It fails if a non-example environment file is tracked, known credential formats or hard-coded secret assignments appear in tracked text/config files, or application source introduces direct runtime logging / raw error serialization.
- CI test environment values are deliberately fake placeholders, not usable credentials. Do not print environment values in workflow steps. GitHub masks configured Actions secrets, but masking is a safety net—not permission to echo them.
- Treat Vercel build/runtime logs and provider dashboards as separate infrastructure surfaces: mark real environment variables as sensitive, restrict dashboard access, and never add debug output that could print them. If a real credential was ever committed or exposed in logs, revoke/rotate it immediately; deleting the visible line is not enough.
- Static checks cannot prove the absence of every possible leak in dependencies or provider-managed infrastructure, and this check does not rewrite historical Git commits. Review/rotate any credential suspected of prior exposure.
