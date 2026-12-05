# Slotwise — security-first SaaS demo

Slotwise is a demo booking directory and storefront built with Next.js, Supabase, Stripe Test Mode, Shopify development stores, Arcjet, Cloudflare Turnstile, and Groq-powered Mimi.

**Security design assumption:** the complete source code, schema, routes, and deployment configuration may be public. Authorization must still hold because it is enforced by trusted server code and database permissions—not hidden routes or secret implementation details.

This is an engineering baseline, not a claim of being unhackable, independently audited, or certified.

## Security boundaries

- **No platform administrator or staff role.** Database membership permits only `owner` and `customer`. An owner is scoped to their own tenant; there is no platform-wide admin account or hidden admin API.
- **Server-side authorization and RLS.** Sensitive mutations validate the authenticated actor and tenant/resource ownership. Supabase RLS and restricted database functions provide a second enforcement boundary.
- **Authentication and CAPTCHA.** Supabase sessions are validated server-side. Login/Google OAuth initiation uses Turnstile, and a second Turnstile challenge is required after authentication before protected pages and non-webhook API routes. Mimi checks the verification timestamp independently.
- **CAPTCHA cannot be forged by the browser.** Authenticated users cannot insert or update `member_profiles.captcha_verified_at`; only the server's service-role path can set it.
- **Abuse controls.** Arcjet protects application traffic. Mimi request size, history, output tokens, per-user/IP/global usage are bounded. Quota ledgers are server-role-only.
- **Mimi isolation.** Mimi receives no provider credentials, privileged tools, database access, or unrestricted execution capability. User turns are screened by Meta Llama Prompt Guard 2 before the primary model; unknown classifier results fail closed. Mimi output is checked for common secret formats and prompt markers. This reduces prompt-injection risk but cannot guarantee zero successful attacks. See [Mimi prompt-injection controls](docs/MIMI_PROMPT_INJECTION.md).
- **Provider webhooks.** Stripe and Shopify handlers verify signatures against bounded raw request bodies and use server-only idempotency records.
- **Secret-safe logging.** Do not log environment objects, tokens, authorization headers, cookies, raw webhook bodies, or full provider errors. The repository scanner checks tracked source, SQL, configuration, and docs for common secret patterns and unsafe logging.

## Roles and tenant access

- `owner`: manages only their own organization/store.
- `customer`: uses customer-facing booking and shopping features.
- There is no `admin`, `staff`, platform owner, master tenant, or support bypass role.

The database constraint is authoritative. Frontend visibility is not authorization.

## Integration restrictions

| Integration | Current restriction |
|---|---|
| Supabase | Preview and Production must use separate projects and environment-suffixed URL, publishable key, and server secret. No legacy unsuffixed fallback. |
| Stripe | **Test Mode only in every deployment.** The server accepts restricted `rk_test_` keys and rejects live-mode keys/events. Use test-mode webhook secrets and test-mode Price IDs. |
| Shopify | Exact environment-specific development-store allowlist; currently only `read_products` scope. Access/refresh tokens are encrypted at rest and never returned to the browser. |
| Cloudflare Turnstile | Separate site/secret keys and allowed hostnames for Preview and Production. Siteverify checks success, action, and hostname. |
| Arcjet | Separate server-only key for each environment; missing configuration fails closed in deployed environments. |
| Groq | Separate server-only key per environment. Mimi has bounded inputs/history/output and server-side quotas. |
| Cron | Separate bearer secret per environment. |

The current environment example is `.env.example`. Variable names ending in `_SANDBOX` are for Preview/local sandbox use; `_LIVE` means the Production deployment's isolated configuration. **Stripe values in both sets must still be Test Mode values.**

## Shopify setup

Configure these webhook topics in the Shopify Dev Dashboard or app configuration:

- `app/uninstalled`
- `customers/data_request`
- `customers/redact`
- `shop/redact`

The HTTPS destination is `<SITE_URL>/api/webhooks/shopify`. Mandatory privacy topics must be configured in the Dev Dashboard/app configuration; the app does not attempt to create them through the Admin GraphQL webhook mutation.

The demo does not persist Shopify customer records. Customer privacy topics are acknowledged because there is no customer dataset to export or erase. If customer data is added, implement and test export/deletion handling before requesting customer-related scopes.

See [Shopify security setup](docs/SHOPIFY_SECURITY_SETUP.md).

## Local development and database tests

1. Create or use an isolated Supabase sandbox project. Do not point local development or Preview at Production.
2. Copy `.env.example` to `.env.local` and fill the sandbox-suffixed values directly from the provider dashboards. Never commit `.env.local`.
3. From `slotwise/`, run `npm ci`.
4. Start local Supabase and apply migrations with `supabase start` and `supabase db reset --local`.
5. Run database privilege tests with `supabase test db`.
6. Run the app with `npm run dev`.

The migration chain is ordered:

1. `0001_init.sql`
2. `0002_members.sql`
3. `0003_shopify_connections.sql`
4. `0004_atomic_mimi_quota.sql`
5. `0005_lock_order_status.sql`
6. `0006_security_hardening.sql`
7. `0007_auth_login_lockout.sql`
8. `0008_demo_no_admin.sql`
9. `0009_integrated_captcha_and_provider_quotas.sql`

Do not apply this chain to an existing remote project until its migration history has been reconciled and the complete chain has passed against an isolated local/sandbox database.

## Deployment prerequisites

- Create a separate Preview Supabase project and configure its `*_SANDBOX` variables.
- Configure separate Production Supabase variables ending in `_LIVE`; do not reuse the Preview project.
- Configure separate Arcjet, Turnstile, Groq, Shopify, Stripe Test Mode, cron, and auth-rate-limit credentials for each environment.
- Set `SUPABASE_AUTH_CAPTCHA_ENABLED_SANDBOX` and `SUPABASE_AUTH_CAPTCHA_ENABLED_LIVE` to `true` only after enabling CAPTCHA in the corresponding Supabase Auth project.
- Configure Google OAuth callback URLs for the relevant deployment hostnames.
- Configure the Shopify webhook topics above.
- Run local database migrations and privilege regression tests before any remote migration or production deployment.

The application intentionally fails closed when required environment-specific credentials are absent. A successful build does not prove provider configuration, tenant isolation, or runtime security.
