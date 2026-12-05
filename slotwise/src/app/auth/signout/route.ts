import { NextResponse } from 'next/server'
import { createClient } from '@/lib/server'

export async function POST(request: Request) {
  const origin = request.headers.get('origin')
  if (!origin || origin !== new URL(request.url).origin) {
    return new Response('Request origin could not be verified.', { status: 403 })
  }

  const sb = await createClient()
  await sb.auth.signOut()
  return NextResponse.redirect(new URL('/login', request.url), 303)
}
