import { writeFileSync, rmSync } from 'node:fs'

// Disposable CI-only values. They are never used for a provider handshake and are
// removed by the workflow's always-run cleanup step after the production build.
const ciOnlyValues = {
  INTEGRATION_MODE: 'sandbox',
  SITE_URL: 'https://slotwise-ci.example',
  NEXT_PUBLIC_SUPABASE_URL_SANDBOX: 'https://slotwise-ci.supabase.co',
  NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_SANDBOX: 'sb_publishable_ci',
  SUPABASE_SECRET_KEY_SANDBOX: 'sb_secret_ci',
  ARCJET_KEY_SANDBOX: 'ajkey_ci',
  NEXT_PUBLIC_TURNSTILE_SITE_KEY_SANDBOX: 'ci_turnstile_site',
  TURNSTILE_SECRET_KEY_SANDBOX: 'ci'.repeat(16),
  TURNSTILE_ALLOWED_HOSTNAMES_SANDBOX: 'slotwise-ci.example',
  SUPABASE_AUTH_CAPTCHA_ENABLED_SANDBOX: 'true',
  AUTH_RATE_LIMIT_SECRET_SANDBOX: 'ci'.repeat(32),
  CRON_SECRET_SANDBOX: 'ci'.repeat(32),
  STRIPE_SECRET_KEY_SANDBOX: 'rk_test_ci',
  STRIPE_WEBHOOK_SECRET_SANDBOX: 'whsec_ci',
  STRIPE_PRICE_PRO_SANDBOX: 'price_ci_pro',
  STRIPE_PRICE_ENTERPRISE_SANDBOX: 'price_ci_enterprise',
  STRIPE_MOCK_CHECKOUT_ENABLED: 'true',
  SHOPIFY_API_KEY_SANDBOX: 'ci_shopify_key',
  SHOPIFY_API_SECRET_SANDBOX: 'ci'.repeat(24),
  SHOPIFY_TOKEN_ENCRYPTION_KEY_SANDBOX: Buffer.alloc(32).toString('base64'),
  SHOPIFY_ALLOWED_SHOPS_SANDBOX: 'ci.myshopify.com',
  SHOPIFY_SCOPES: 'read_products',
  SHOPIFY_API_VERSION: '2026-10',
  GROQ_API_KEY_SANDBOX: 'gsk_ci',
  MIMI_RATE_LIMIT_SECRET_SANDBOX: 'ci'.repeat(32),
}

const file = '.env.local'
rmSync(file, { force: true })
writeFileSync(file, Object.entries(ciOnlyValues).map(([key, value]) => `${key}=${value}`).join('\n') + '\n', {
  encoding: 'utf8',
  mode: 0o600,
})
