# Shopify integration security setup

## Minimum permissions

The current integration requests only `read_products`. It does not request order, inventory, customer, or write access. Do not expand the scope list until a corresponding feature is implemented and reviewed.

Set `SHOPIFY_SCOPES=read_products` and populate the exact development-store hostnames in the environment-specific `SHOPIFY_ALLOWED_SHOPS_SANDBOX` or `SHOPIFY_ALLOWED_SHOPS_LIVE` variable. An empty allowlist denies all OAuth connections.

Shopify Admin API access tokens and refresh tokens are encrypted before being stored. They are not returned to browser clients. The database tables holding OAuth state and webhook receipts are service-role-only.

## Required webhook configuration

Configure these subscriptions in the Shopify Dev Dashboard app configuration (or the app's Shopify configuration file):

- `app/uninstalled`
- `customers/data_request`
- `customers/redact`
- `shop/redact`

Use the exact HTTPS endpoint:

```text
<SITE_URL>/api/webhooks/shopify
```

Use the app's configured webhook API version (currently `2026-10`). Shopify documents that mandatory compliance topics must be configured in the Dev Dashboard or app configuration; they cannot be created through the Admin GraphQL webhook-subscription mutation. See:
- https://shopify.dev/docs/apps/build/webhooks/subscribe
- https://shopify.dev/docs/apps/build/privacy-law-compliance

The webhook handler verifies the raw-body HMAC, bounds the payload, restricts shop domains to the environment allowlist, and uses a service-role database function for idempotency and uninstall/redaction processing.

The demo does not store Shopify customer records. The customer data-request and customer-redact topics are acknowledged without returning or deleting customer records because none are persisted. If customer data is added later, implement and test the corresponding export/deletion workflow before requesting customer-related scopes.

## Deployment checks

- Use a separate Shopify app/client secret for each deployment environment.
- Never place the Shopify app secret or token-encryption key in a `NEXT_PUBLIC_*` variable.
- Set `SHOPIFY_TOKEN_ENCRYPTION_KEY_SANDBOX` and `SHOPIFY_TOKEN_ENCRYPTION_KEY_LIVE` to separate randomly generated 32-byte keys encoded as Base64.
- Keep the development-store allowlist environment-specific.
- Verify all four webhook subscriptions point to the exact deployed HTTPS endpoint before accepting test installations.
