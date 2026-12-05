import 'server-only'

export type IntegrationMode = 'sandbox' | 'live'
export type PaidPlan = 'pro' | 'enterprise'

export function getArcjetKey(): string {
  const mode = getIntegrationMode()
  if (!mode) return ''
  return process.env[`ARCJET_KEY_${mode.toUpperCase()}`] ?? ''
}

export function getSupabasePublicConfig() {
  const mode = getIntegrationMode()
  if (mode === 'sandbox') return {
    url: process.env.NEXT_PUBLIC_SUPABASE_URL_SANDBOX ?? '',
    publishableKey: process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_SANDBOX ?? '',
  }
  if (mode === 'live') return {
    url: process.env.NEXT_PUBLIC_SUPABASE_URL_LIVE ?? '',
    publishableKey: process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_LIVE ?? '',
  }
  return { url: '', publishableKey: '' }
}

export function getSupabaseSecretKey(): string {
  const mode = getIntegrationMode()
  if (mode === 'sandbox') return process.env.SUPABASE_SECRET_KEY_SANDBOX ?? ''
  if (mode === 'live') return process.env.SUPABASE_SECRET_KEY_LIVE ?? ''
  return ''
}

/**
 * Production must explicitly choose live; Preview must explicitly choose sandbox.
 * There is intentionally no fallback to legacy unsuffixed provider keys.
 */
export function getIntegrationMode(): IntegrationMode | null {
  const value = process.env.INTEGRATION_MODE
  if (value === 'sandbox' || value === 'live') return value
  if (process.env.NODE_ENV !== 'production') return 'sandbox'
  return null
}

export function getSiteUrl(): string {
  if (process.env.SITE_URL) return process.env.SITE_URL.replace(/\/$/, '')
  if (process.env.VERCEL_ENV === 'preview' && process.env.VERCEL_URL) return `https://${process.env.VERCEL_URL}`
  if (process.env.NODE_ENV !== 'production') return 'http://localhost:3000'
  return ''
}

function selectedSecret(name: string): string {
  const mode = getIntegrationMode()
  if (!mode) return ''
  return process.env[`${name}_${mode.toUpperCase()}`] ?? ''
}

export function getStripeSecretKey(): string {
  // This is a public demo: even the production deployment must use Stripe TEST mode.
  // Restricted test keys are accepted; live-mode keys are rejected unconditionally.
  const key = selectedSecret('STRIPE_SECRET_KEY')
  if (!key || !key.startsWith('rk_test_')) {
    throw new Error('A restricted Stripe TEST-mode key is required in every environment')
  }
  return key
}

export function getStripeWebhookSecret(): string {
  const key = selectedSecret('STRIPE_WEBHOOK_SECRET')
  if (!key.startsWith('whsec_')) throw new Error('Stripe webhook secret is not configured for the selected integration mode')
  return key
}

export function getStripePriceId(plan: PaidPlan): string {
  const key = selectedSecret(plan === 'pro' ? 'STRIPE_PRICE_PRO' : 'STRIPE_PRICE_ENTERPRISE')
  if (!key.startsWith('price_')) throw new Error('Stripe price is not configured for the selected integration mode')
  return key
}

export function getShopifyApiKey(): string {
  const key = selectedSecret('SHOPIFY_API_KEY')
  if (!key) throw new Error('Shopify API key is not configured for the selected integration mode')
  return key
}

export function getShopifyApiSecret(): string {
  const key = selectedSecret('SHOPIFY_API_SECRET')
  if (!key) throw new Error('Shopify API secret is not configured for the selected integration mode')
  return key
}

export function getShopifyTokenEncryptionKey(): string {
  const key = selectedSecret('SHOPIFY_TOKEN_ENCRYPTION_KEY')
  if (!key) throw new Error('Shopify token encryption key is not configured for the selected integration mode')
  return key
}

export function getShopifyAllowedShops(): string[] {
  return selectedSecret('SHOPIFY_ALLOWED_SHOPS')
    .split(',')
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean)
}

export function getShopifyScopes(): string[] {
  const allowed = new Set(['read_products'])
  const scopes = (process.env.SHOPIFY_SCOPES ?? 'read_products')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean)
  if (!scopes.length || scopes.some((scope) => !allowed.has(scope))) {
    throw new Error('Only explicitly implemented read-only Shopify scopes are allowed')
  }
  return scopes
}

export function getTurnstileSiteKey(): string {
  return selectedSecret('NEXT_PUBLIC_TURNSTILE_SITE_KEY')
}

export function getTurnstileSecretKey(): string {
  return selectedSecret('TURNSTILE_SECRET_KEY')
}

export function getTurnstileAllowedHostnames(): string[] {
  const configured = selectedSecret('TURNSTILE_ALLOWED_HOSTNAMES')
    .split(',')
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean)
  const values = new Set(configured)
  if (process.env.SITE_URL) {
    try { values.add(new URL(process.env.SITE_URL).hostname.toLowerCase()) } catch {}
  }
  if (process.env.VERCEL_URL) values.add(process.env.VERCEL_URL.split(':')[0].toLowerCase())
  return [...values]
}

export function getMimiRateLimitSecret(): string {
  const mode = getIntegrationMode()
  if (!mode) return ''
  return process.env[`MIMI_RATE_LIMIT_SECRET_${mode.toUpperCase()}`] ?? getSupabaseSecretKey()
}

export function getCronSecret(): string {
  return selectedSecret('CRON_SECRET')
}

export function getAuthRateLimitSecret(): string {
  return selectedSecret('AUTH_RATE_LIMIT_SECRET') || getSupabaseSecretKey()
}

export function isSupabaseAuthCaptchaEnabled(): boolean {
  return selectedSecret('SUPABASE_AUTH_CAPTCHA_ENABLED') === 'true'
}

export function getGroqApiKey(): string {
  const key = selectedSecret('GROQ_API_KEY')
  if (!key) throw new Error('Groq API key is not configured for the selected integration mode')
  return key
}

export function integrationReadiness() {
  const mode = getIntegrationMode()
  const present = (name: string) => !!selectedSecret(name)
  const valid = (fn: () => unknown) => {
    try { fn(); return true } catch { return false }
  }
  const stripeReady = mode !== null &&
    valid(getStripeSecretKey) && valid(getStripeWebhookSecret) &&
    valid(() => getStripePriceId('pro')) && valid(() => getStripePriceId('enterprise'))
  const shopifyReady = mode !== null &&
    valid(getShopifyApiKey) && valid(getShopifyApiSecret) &&
    getShopifyAllowedShops().length > 0 &&
    valid(() => {
      const decoded = Buffer.from(getShopifyTokenEncryptionKey(), 'base64')
      if (decoded.length !== 32) throw new Error('Invalid encryption key length')
    })
  const groqReady = mode !== null && valid(getGroqApiKey)
  const arcjetReady = mode !== null && !!getArcjetKey()
  const supabaseConfig = getSupabasePublicConfig()
  const supabaseReady = !!supabaseConfig.url && !!supabaseConfig.publishableKey && !!getSupabaseSecretKey()
  return {
    mode: mode ?? 'not_configured',
    supabase: { configured: supabaseReady, secret: getSupabaseSecretKey() ? '••••••••' : '', scope: 'environment_project' },
    arcjet: { configured: arcjetReady, secret: arcjetReady ? '••••••••' : '', scope: 'environment' },
    stripe: {
      configured: stripeReady,
      secret: present('STRIPE_SECRET_KEY') ? '••••••••' : '',
      webhook: present('STRIPE_WEBHOOK_SECRET') ? '••••••••' : '',
      prices: present('STRIPE_PRICE_PRO') && present('STRIPE_PRICE_ENTERPRISE'),
      scope: 'platform',
    },
    shopify: {
      configured: shopifyReady,
      secret: present('SHOPIFY_API_SECRET') ? '••••••••' : '',
      scope: 'organization_connection',
    },
    groq: {
      configured: groqReady,
      secret: present('GROQ_API_KEY') ? '••••••••' : '',
      quotaProfile: mode === 'sandbox' ? 'sandbox_low_quota' : mode === 'live' ? 'production_quota' : 'disabled',
      scope: 'platform',
    },
  }
}
