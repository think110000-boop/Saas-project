import { NextResponse } from 'next/server'
import { readBoundedText } from '@/lib/request-body'
import { createAdmin, createClient } from '@/lib/server'
import { getTurnstileAllowedHostnames, getTurnstileSecretKey, getTurnstileSiteKey } from '@/lib/integration-secrets'

export const runtime = 'nodejs'

type SiteverifyResponse = {
  success?: boolean
  hostname?: string
  action?: string
}


export async function POST(request: Request) {
  const origin = request.headers.get('origin')
  if (!origin || origin !== new URL(request.url).origin) {
    return NextResponse.json({ error: 'Verification request rejected.' }, { status: 403 })
  }

  const sb = await createClient()
  const { data: { user } } = await sb.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Sign in before verification.' }, { status: 401 })

  const siteKey = getTurnstileSiteKey()
  const secret = getTurnstileSecretKey()
  const hosts = new Set(getTurnstileAllowedHostnames())
  if (!siteKey || !secret || hosts.size === 0) {
    return NextResponse.json({ error: 'Human verification is not configured. Please try again later.' }, { status: 503 })
  }

  if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json')) {
    return NextResponse.json({ error: 'Invalid verification request.' }, { status: 415 })
  }
  const rawBody = await readBoundedText(request, 4096)
  if (!rawBody) return NextResponse.json({ error: 'Invalid verification request.' }, { status: 400 })

  let body: unknown
  try { body = JSON.parse(rawBody) } catch {
    return NextResponse.json({ error: 'Invalid verification request.' }, { status: 400 })
  }

  const token = body && typeof body === 'object' && 'token' in body
    ? (body as { token?: unknown }).token
    : null
  if (typeof token !== 'string' || token.length < 10 || token.length > 2048) {
    return NextResponse.json({ error: 'Complete the human check and try again.' }, { status: 400 })
  }

  let result: SiteverifyResponse
  try {
    const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret, response: token }),
      cache: 'no-store',
      signal: AbortSignal.timeout(8000),
    })
    if (!response.ok) return NextResponse.json({ error: 'Verification service is temporarily unavailable.' }, { status: 503 })
    result = await response.json() as SiteverifyResponse
  } catch {
    return NextResponse.json({ error: 'Verification service is temporarily unavailable.' }, { status: 503 })
  }

  const hostname = result.hostname?.toLowerCase() ?? ''
  if (!result.success || result.action !== 'slotwise_access' || !hosts.has(hostname)) {
    return NextResponse.json({ error: 'Human verification failed. Please try again.' }, { status: 403 })
  }

  // Only the service-role server client can set this timestamp. The migration also
  // removes browser INSERT/UPDATE privileges for this column to prevent self-verification.
  const verifiedAt = new Date().toISOString()
  const { error } = await createAdmin()
    .from('member_profiles')
    .upsert({ user_id: user.id, captcha_verified_at: verifiedAt }, { onConflict: 'user_id' })

  if (error) return NextResponse.json({ error: 'Verification could not be saved. Please try again.' }, { status: 503 })
  return NextResponse.json({ verified: true }, { headers: { 'Cache-Control': 'no-store' } })
}
