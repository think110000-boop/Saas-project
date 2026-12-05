import { randomBytes } from 'node:crypto'
import { NextRequest, NextResponse } from 'next/server'
import { createAdmin, createClient } from '@/lib/server'
import { hasFreshCaptchaVerification } from '@/lib/auth-security'
import { allowedShopifyScopes, hashShopifyNonce, isAllowedShopDomain, signShopifyState } from '@/lib/shopify-crypto'
import { getShopifyApiKey, getShopifyApiSecret } from '@/lib/integration-secrets'

export const runtime = 'nodejs'

function siteUrl(request: NextRequest) {
  if (process.env.SITE_URL) return process.env.SITE_URL.replace(/\/$/, '')
  if (process.env.VERCEL_ENV === 'preview' && process.env.VERCEL_URL) return `https://${process.env.VERCEL_URL}`
  if (process.env.NODE_ENV !== 'production') return request.nextUrl.origin
  return ''
}

function redirectStatus(site: string, code: string) {
  if (!site) return NextResponse.json({ error: 'Shopify integration is not configured.' }, { status: 503 })
  const url = new URL('/dashboard', site)
  url.searchParams.set('shopify', code)
  return NextResponse.redirect(url)
}

export async function GET(request: NextRequest) {
  const site = siteUrl(request)
  const origin = request.headers.get('origin')
  const fetchSite = request.headers.get('sec-fetch-site')
  if (!site || fetchSite !== 'same-origin' || (origin && origin !== new URL(site).origin)) {
    return redirectStatus(site, 'forbidden')
  }

  let apiKey = ''
  try { apiKey = getShopifyApiKey(); getShopifyApiSecret() } catch { /* fail closed below */ }
  if (!site || !apiKey) return redirectStatus(site, 'not_configured')

  const orgId = request.nextUrl.searchParams.get('org')
  const shop = request.nextUrl.searchParams.get('shop')?.trim().toLowerCase()
  if (!orgId || !shop || !isAllowedShopDomain(shop)) return redirectStatus(site, 'invalid_store')

  const sb = await createClient()
  const { data: { user } } = await sb.auth.getUser()
  if (!user) return NextResponse.redirect(new URL('/login?next=%2Fdashboard', site))
  if (!(await hasFreshCaptchaVerification(sb, user.id))) return redirectStatus(site, 'verification_required')

  const { data: membership } = await sb.from('org_members')
    .select('role').eq('org_id', orgId).eq('user_id', user.id).maybeSingle()
  if (!membership || membership.role !== 'owner') return redirectStatus(site, 'forbidden')

  const { data: org } = await sb.from('organizations').select('id,slug').eq('id', orgId).maybeSingle()
  if (!org) return redirectStatus(site, 'invalid_store')

  let scopes: string[]
  try { scopes = allowedShopifyScopes() } catch { return redirectStatus(site, 'invalid_scopes') }

  const nonce = randomBytes(24).toString('base64url')
  const expiresAt = Date.now() + 10 * 60 * 1000
  const payload = Buffer.from(JSON.stringify({
    orgId: org.id,
    orgSlug: org.slug,
    userId: user.id,
    expiresAt,
    nonce,
  })).toString('base64url')
  const state = `${payload}.${signShopifyState(payload)}`

  const admin = createAdmin()
  const { error: cleanupError } = await admin.from('shopify_oauth_states')
    .delete().lt('expires_at', new Date().toISOString())
  if (cleanupError) return redirectStatus(site, 'temporarily_unavailable')

  const { error: stateError } = await admin.from('shopify_oauth_states').insert({
    nonce_hash: hashShopifyNonce(nonce),
    org_id: org.id,
    user_id: user.id,
    shop_domain: shop,
    expires_at: new Date(expiresAt).toISOString(),
  })
  if (stateError) return redirectStatus(site, 'temporarily_unavailable')

  const authorize = new URL(`https://${shop}/admin/oauth/authorize`)
  authorize.searchParams.set('client_id', apiKey)
  authorize.searchParams.set('scope', scopes.join(','))
  authorize.searchParams.set('redirect_uri', `${site}/api/integrations/shopify/callback`)
  authorize.searchParams.set('state', state)

  const response = NextResponse.redirect(authorize)
  response.headers.set('Cache-Control', 'no-store')
  response.cookies.set('slotwise_shopify_oauth', state, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/api/integrations/shopify',
    maxAge: 10 * 60,
  })
  return response
}
