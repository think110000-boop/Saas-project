# Slotwise security model

## Design assumption

Assume an attacker can read the entire repository, migrations, API routes, and deployment configuration. Security must come from server-side authorization, database permissions, cryptographic verification, and private credentials—not hidden code or routes.

## Roles and tenant boundaries

- The application has no platform administrator or staff role.
- Database membership is constrained to `owner` and `customer`.
- An owner can manage only the tenant they own. Ownership is checked against the authenticated session and the requested tenant on the server.
- Browser-provided user IDs, tenant IDs, roles, payment statuses, and CAPTCHA timestamps are never trusted as proof of authorization.
- Supabase RLS remains enabled for exposed tables. Sensitive provider-token, quota, OAuth-state, webhook-receipt, and Stripe-event tables are service-role-only.

## Authentication and human verification

- Supabase sessions are validated server-side.
- Login and Google OAuth initiation require a valid Turnstile token.
- After authentication (including Google OAuth), middleware requires a second Turnstile check before protected pages and non-webhook API routes.
- Mimi independently checks the verification timestamp before processing a request.
- The verification timestamp is written only by the server using the service-role client. Authenticated users cannot insert or update that column; the database migration grants insert permission only for ordinary profile fields.
- CAPTCHA is an abuse-control signal, not an authorization substitute. Resource ownership checks and RLS remain mandatory.

## Provider isolation

- The code requires Preview and Production to use separate Supabase projects and separate suffixed credentials. No legacy unsuffixed Supabase fallback is permitted; deployment remains blocked until both environments are configured.
- Arcjet, Groq, Turnstile, Shopify, Stripe, cron bearer secrets, and login-rate-limit peppers are selected by deployment mode.
- Stripe is test-only in every deployment. The server rejects `sk_live_` and `rk_live_` credentials; only restricted `rk_test_` keys are accepted.
- Shopify connections are limited to exact environment-specific development-store allowlists. The app requests only the currently implemented `read_products` scope.
- Shopify access and refresh tokens are encrypted before database storage and are never returned to browser clients.

## API and integration boundaries

- Protected mutations must validate the authenticated actor and resource ownership server-side; each new endpoint must be reviewed against this rule before merge.
- Request bodies for Mimi and provider webhooks have hard byte limits.
- Stripe and Shopify webhooks verify signatures against the exact raw body before processing.
- Webhook processing uses server-only idempotency receipts and database functions.
- Shopify mandatory privacy webhooks must be configured in the Shopify Dev Dashboard or app configuration. The application does not attempt to create mandatory compliance topics through the Admin GraphQL mutation.
- Mimi has no privileged tools, database access, credentials, or unrestricted execution context. Requests, history, and output tokens are bounded; quota accounting is server-only. Every user-authored turn included in context is screened by Meta Llama Prompt Guard 2 86M before the primary model call. Unknown classifier responses, provider errors and timeouts fail closed. Model output is checked for common credential formats and prompt markers. See `docs/MIMI_PROMPT_INJECTION.md` for the pipeline, limitations and red-team cases.

## Logging

- Runtime code must not write arbitrary request bodies, headers, provider responses, exceptions, tokens, or environment objects to logs.
- The repository security scanner checks tracked source, SQL, configuration, and documentation for credential patterns, secret-like public environment variables, and unsafe runtime logging.
- Static scanning cannot prove that every runtime log path is safe; changes to logging must be reviewed and tested with canary secrets.

## Verification

The CI pipeline runs dependency audit, lint/type checks, production build, the repository security scanner, and CodeQL extended analysis. The SQL regression suite in `supabase/tests/security_privileges.sql` verifies critical grants and privilege boundaries after migrations are applied.

A successful build or static scan is not a penetration test, independent audit, or compliance certification. Do not claim that the system is unhackable or 100% secure. Before deployment, verify provider configuration, the isolated Preview Supabase project, migration history, database regression tests, and live provider sandbox handshakes.
