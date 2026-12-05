import { createServerClient } from '@supabase/ssr'
import { protectIncoming } from '@/lib/arcjet'
import { NextResponse, type NextRequest } from 'next/server'

function applySecurityHeaders(response: NextResponse, contentSecurityPolicy: string) {
  response.headers.set('Content-Security-Policy', contentSecurityPolicy)
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin')
  response.headers.set('X-Content-Type-Options', 'nosniff')
  response.headers.set('X-Frame-Options', 'DENY')
  response.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
  if (process.env.NODE_ENV === 'production') response.headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload')
  return response
}

// The middleware must live beside src/app so Next.js discovers it.
// A per-request nonce authorizes Next.js hydration scripts without unsafe-inline.
export async function middleware(request: NextRequest) {
  // Arcjet is deliberately the first request-path security decision, before auth refresh or app logic.
  const protection = await protectIncoming(request, request.nextUrl.pathname === '/login' ? 'auth' : 'app')
  if (!protection.allowed) {
    return NextResponse.json(
      {
        error: protection.code === 'rate_limited' ? 'Too many requests.' : 'Request could not be authorized.',
        ...(request.nextUrl.pathname === '/api/integrations/status' ? { status: 'not_authorized_for_account', integrations: {} } : {}),
      },
      { status: protection.status, headers: { 'Cache-Control': 'no-store', 'Retry-After': protection.retryAfter ?? '60' } },
    )
  }

  const nonce = btoa(crypto.randomUUID())
  const mode = process.env.INTEGRATION_MODE ?? (process.env.NODE_ENV === 'production' ? undefined : 'sandbox')
  const supabaseUrl = mode === 'sandbox'
    ? process.env.NEXT_PUBLIC_SUPABASE_URL_SANDBOX
    : mode === 'live'
      ? process.env.NEXT_PUBLIC_SUPABASE_URL_LIVE
      : undefined
  const supabasePublishableKey = mode === 'sandbox'
    ? process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_SANDBOX
    : mode === 'live'
      ? process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY_LIVE
      : undefined
  if (!supabaseUrl || !supabasePublishableKey) {
    return NextResponse.json({ error: 'Environment database is not configured.' }, { status: 503, headers: { 'Cache-Control': 'no-store' } })
  }
  let supabaseOrigin = ''
  let supabaseWebSocketOrigin = ''

  if (supabaseUrl) {
    try {
      const parsed = new URL(supabaseUrl)
      supabaseOrigin = parsed.origin
      supabaseWebSocketOrigin = parsed.protocol === 'https:' ? `wss://${parsed.host}` : `ws://${parsed.host}`
    } catch {
      // Invalid configuration is handled by the Supabase client.
    }
  }

  let analyticsOrigin = ''
  const analyticsSrc = process.env.ANALYTICS_SRC
  if (analyticsSrc) {
    try {
      const parsed = new URL(analyticsSrc)
      if (parsed.protocol === 'https:') analyticsOrigin = ` ${parsed.origin}`
    } catch {
      // Never widen script-src for an invalid analytics URL.
    }
  }

  const contentSecurityPolicy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' https://challenges.cloudflare.com${analyticsOrigin}`,
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob: https:",
    "font-src 'self' data:",
    `connect-src 'self' ${supabaseOrigin} ${supabaseWebSocketOrigin} https://api.stripe.com https://challenges.cloudflare.com`,
    "frame-src 'self' https://checkout.stripe.com https://js.stripe.com https://challenges.cloudflare.com",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self' https://checkout.stripe.com",
    "frame-ancestors 'none'",
    "upgrade-insecure-requests",
  ].join('; ')

  const requestHeaders = new Headers(request.headers)
  requestHeaders.set('x-nonce', nonce)
  requestHeaders.set('Content-Security-Policy', contentSecurityPolicy)

  let response = applySecurityHeaders(
    NextResponse.next({ request: { headers: requestHeaders } }),
    contentSecurityPolicy,
  )

  const supabase = createServerClient(
    supabaseUrl,
    supabasePublishableKey,
    {
      cookies: {
        getAll: () => request.cookies.getAll(),
        setAll(cookiesToSet, headers: Record<string, string> = {}) {
          cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value))
          requestHeaders.set('cookie', request.cookies.toString())
          response = applySecurityHeaders(
            NextResponse.next({ request: { headers: requestHeaders } }),
            contentSecurityPolicy,
          )
          cookiesToSet.forEach(({ name, value, options }) =>
            response.cookies.set(name, value, {
              ...options,
              httpOnly: true,
              sameSite: 'lax',
              secure: process.env.NODE_ENV === 'production',
            }),
          )
          Object.entries(headers).forEach(([key, value]) => response.headers.set(key, value))
        },
      },
    },
  )

  const { data: { user } } = await supabase.auth.getUser()
  const { pathname } = request.nextUrl

  // Complete the second-stage CAPTCHA after authentication (including Google OAuth).
  // Every protected page and non-webhook API request passes this gate; protected
  // handlers also verify the timestamp themselves before costly or sensitive work.
  const captchaExempt =
    pathname === '/captcha' ||
    pathname.startsWith('/captcha/') ||
    pathname === '/api/captcha/verify' ||
    pathname.startsWith('/auth/') ||
    pathname.startsWith('/api/webhooks/')

  if (user && !captchaExempt) {
    const { data: profile, error } = await supabase
      .from('member_profiles')
      .select('captcha_verified_at')
      .eq('user_id', user.id)
      .maybeSingle()

    const verifiedAt = profile?.captcha_verified_at ? Date.parse(profile.captcha_verified_at) : NaN
    const isVerified = !error && Number.isFinite(verifiedAt) &&
      verifiedAt <= Date.now() && Date.now() - verifiedAt < 24 * 60 * 60 * 1000

    if (!isVerified) {
      if (pathname.startsWith('/api/')) {
        return applySecurityHeaders(
          NextResponse.json(
            { error: 'Complete human verification before continuing.' },
            { status: 403, headers: { 'Cache-Control': 'no-store' } },
          ),
          contentSecurityPolicy,
        )
      }
      const url = request.nextUrl.clone()
      url.pathname = '/captcha'
      url.search = ''
      url.searchParams.set('next', `${pathname}${request.nextUrl.search}`)
      return applySecurityHeaders(NextResponse.redirect(url), contentSecurityPolicy)
    }
  }

  if (!user && (pathname === '/scheduled' || pathname.startsWith('/scheduled/'))) {
    const url = request.nextUrl.clone()
    url.pathname = '/scheduled-access'
    url.search = '?next=%2Fscheduled'
    return applySecurityHeaders(NextResponse.redirect(url), contentSecurityPolicy)
  }

  if (!user && pathname.startsWith('/dashboard')) {
    const url = request.nextUrl.clone()
    url.pathname = '/login'
    url.search = `?next=${encodeURIComponent(pathname)}`
    return applySecurityHeaders(NextResponse.redirect(url), contentSecurityPolicy)
  }

  return response
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|api/webhooks).*)'],
}
