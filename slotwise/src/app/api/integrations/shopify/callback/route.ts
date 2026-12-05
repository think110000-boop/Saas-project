import { NextRequest, NextResponse } from 'next/server'
import { createHmac } from 'node:crypto'
import { createClient, createAdmin } from '@/lib/server'
import { hasFreshCaptchaVerification } from '@/lib/auth-security'
import {
  allowedShopifyScopes,
  encryptShopifyToken,
  hashShopifyNonce,
  isAllowedShopDomain,
  safeEqual,
  signShopifyState,
} from '@/lib/shopify-crypto'
import {
  getShopifyApiKey,
  getShopifyApiSecret,
  getShopifyTokenEncryptionKey,
} from '@/lib/integration-secrets'

export const runtime = 'nodejs'

type OAuthState = {
  orgId: string
  orgSlug: string
  userId: string
  expiresAt: number
  nonce: string
}
type TokenResponse = {
  access_token?: string
  refresh_token?: string
  expires_in?: number
  refresh_token_expires_in?: number
  scope?: string
}
function siteUrl(request: NextRequest) {
  if (process.env.SITE_URL) return process.env.SITE_URL.replace(/\/$/, '')
  if (process.env.VERCEL_ENV === 'preview' && process.env.VERCEL_URL) return `https://${process.env.VERCEL_URL}`
  if (process.env.NODE_ENV !== 'production') return request.nextUrl.origin
  return ''
}

function validCallbackHmac(params: URLSearchParams) {
  const received = params.get('hmac')
  let secret: string
  try { secret = getShopifyApiSecret() } catch { return false }
  if (!received || !/^[a-f0-9]{64}$/i.test(received)) return false
  const message = [...params.entries()]
    .filter(([key]) => key !== 'hmac' && key !== 'signature')
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join('&')
  const expected = createHmac('sha256', secret).update(message).digest('hex')
  return safeEqual(received.toLowerCase(), expected)
}

function fail(request: NextRequest, code: string, slug?: string) {
  const base = siteUrl(request)
  const response = base
    ? (() => {
        const url = new URL('/dashboard', base)
        if (slug) url.searchParams.set('org', slug)
        url.searchParams.set('shopify', code)
        return NextResponse.redirect(url)
      })()
    : NextResponse.json({ error: 'Shopify integration is not configured.' }, { status: 503 })
  response.headers.set('Cache-Control', 'no-store')
  response.cookies.set('slotwise_shopify_oauth', '', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/api/integrations/shopify',
    maxAge: 0,
  })
  return response
}

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams
  const shop = params.get('shop')?.toLowerCase() ?? ''
  const code = params.get('code')
  const state = params.get('state') ?? ''
  if (!isAllowedShopDomain(shop) || !code || code.length > 1024 ||
      !state || state.length > 4096 || state.split('.').length !== 2 || !validCallbackHmac(params)) {
    return fail(request, 'verification_failed')
  }

  const cookieState = request.cookies.get('slotwise_shopify_oauth')?.value
  if (!cookieState || !safeEqual(cookieState, state)) return fail(request, 'state_failed')

  const [payload, signature] = state.split('.')
  if (!payload || !signature || !safeEqual(signature, signShopifyState(payload))) return fail(request, 'state_failed')

  let context: OAuthState
  try {
    context = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as OAuthState
  } catch {
    return fail(request, 'state_failed')
  }
  if (!context.orgId || !context.userId || !context.orgSlug ||
      !context.nonce || !Number.isFinite(context.expiresAt) || context.expiresAt <= Date.now()) {
    return fail(request, 'state_expired', context.orgSlug)
  }

  const sb = await createClient()
  const { data: { user } } = await sb.auth.getUser()
  if (!user || user.id !== context.userId) return fail(request, 'session_changed', context.orgSlug)
  if (!(await hasFreshCaptchaVerification(sb, user.id))) return fail(request, 'verification_required', context.orgSlug)

  const { data: membership } = await sb.from('org_members')
    .select('role').eq('org_id', context.orgId).eq('user_id', user.id).maybeSingle()
  if (!membership || membership.role !== 'owner') return fail(request, 'forbidden', context.orgSlug)

  const admin = createAdmin()
  const { data: consumedState, error: consumeError } = await admin
    .from('shopify_oauth_states')
    .update({ consumed_at: new Date().toISOString() })
    .eq('nonce_hash', hashShopifyNonce(context.nonce))
    .eq('org_id', context.orgId)
    .eq('user_id', user.id)
    .eq('shop_domain', shop)
    .is('consumed_at', null)
    .gt('expires_at', new Date().toISOString())
    .select('nonce_hash')
    .maybeSingle()
  if (consumeError || !consumedState) return fail(request, 'state_replayed', context.orgSlug)

  let apiKey = ''
  let apiSecret = ''
  let encryptionKey = ''
  const site = siteUrl(request)
  try {
    apiKey = getShopifyApiKey()
    apiSecret = getShopifyApiSecret()
    encryptionKey = getShopifyTokenEncryptionKey()
  } catch {
    return fail(request, 'not_configured', context.orgSlug)
  }
  if (!site || !apiKey || !apiSecret || !encryptionKey) return fail(request, 'not_configured', context.orgSlug)

  let token: TokenResponse
  try {
    const response = await fetch(`https://${shop}/admin/oauth/access_token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: apiKey,
        client_secret: apiSecret,
        code,
        expiring: '1',
      }),
      cache: 'no-store',
      signal: AbortSignal.timeout(8000),
    })
    if (!response.ok) return fail(request, 'token_exchange_failed', context.orgSlug)
    token = await response.json() as TokenResponse
  } catch {
    return fail(request, 'token_exchange_failed', context.orgSlug)
  }

  let requestedScopes: string[]
  try { requestedScopes = allowedShopifyScopes() } catch {
    return fail(request, 'invalid_scopes', context.orgSlug)
  }
  const grantedScopes = (token.scope ?? '').split(',').map((scope) => scope.trim()).filter(Boolean)
  if (!token.access_token?.startsWith('shpat_') ||
      !token.refresh_token?.startsWith('shprt_') ||
      !Number.isFinite(token.expires_in) || (token.expires_in ?? 0) <= 0 ||
      !Number.isFinite(token.refresh_token_expires_in) || (token.refresh_token_expires_in ?? 0) <= 0 ||
      requestedScopes.some((scope) => !grantedScopes.includes(scope)) ||
      grantedScopes.some((scope) => !requestedScopes.includes(scope))) {
    return fail(request, 'token_response_invalid', context.orgSlug)
  }

  const { error } = await admin.from('shopify_connections').upsert({
    org_id: context.orgId,
    shop_domain: shop,
    access_token_encrypted: encryptShopifyToken(token.access_token),
    refresh_token_encrypted: encryptShopifyToken(token.refresh_token),
    access_token_expires_at: new Date(Date.now() + token.expires_in! * 1000).toISOString(),
    refresh_token_expires_at: new Date(Date.now() + token.refresh_token_expires_in! * 1000).toISOString(),
    granted_scopes: token.scope ?? '',
    connected_by: user.id,
    updated_at: new Date().toISOString(),
  }, { onConflict: 'org_id' })
  if (error) return fail(request, 'save_failed', context.orgSlug)

  const success = NextResponse.redirect(new URL(
    `/dashboard?org=${encodeURIComponent(context.orgSlug)}&shopify=connected`,
    site,
  ))
  success.headers.set('Cache-Control', 'no-store')
  success.cookies.set('slotwise_shopify_oauth', '', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/api/integrations/shopify',
    maxAge: 0,
  })
  return success
}
