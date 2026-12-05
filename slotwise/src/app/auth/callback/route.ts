import { NextResponse } from 'next/server'
import { createClient } from '@/lib/server'
import { getSiteUrl } from '@/lib/integration-secrets'
import { safeNext } from '@/lib/util'

export async function GET(req: Request) {
  const site = getSiteUrl()
  if (!site) return new Response('Authentication callback is not configured.', { status: 503 })

  const requestUrl = new URL(req.url)
  const siteOrigin = new URL(site).origin
  if (requestUrl.origin !== siteOrigin) {
    return new Response('Authentication callback origin rejected.', { status: 403 })
  }

  const next = safeNext(requestUrl.searchParams.get('next'), '/booking')
  const code = requestUrl.searchParams.get('code')
  const providerError = requestUrl.searchParams.has('error') || requestUrl.searchParams.has('error_description')

  const failed = () => {
    const target = new URL('/login', site)
    target.searchParams.set('next', next)
    target.searchParams.set('oauth_error', 'google')
    return NextResponse.redirect(target)
  }

  if (!code || code.length > 2048 || providerError) return failed()

  try {
    const { error } = await (await createClient()).auth.exchangeCodeForSession(code)
    if (error) return failed()
  } catch {
    return failed()
  }

  return NextResponse.redirect(new URL(next, site))
}
