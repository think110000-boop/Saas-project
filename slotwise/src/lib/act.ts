import 'server-only'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/server'
import { hasFreshCaptchaVerification } from '@/lib/auth-security'

const KNOWN = /^(READ_ONLY|PLAN_LIMIT|OUT_OF_STOCK|NOT_FOUND|INVALID|AUTH_REQUIRED|FORBIDDEN|RATE_LIMIT)/

/** Only messages we raised ourselves reach the user; anything else is hidden. */
export function explain(e: { code?: string; message: string }) {
  if (e.code === '23P01') return 'That time slot was just taken. Pick another one.'
  if (e.code === '42501') return 'You do not have permission for that.'
  if (e.code === '23505') return 'That value already exists.'
  return KNOWN.test(e.message) ? e.message.replace(/^[A-Z_]+:\s*/, '') : 'Something went wrong.'
}

// Flash messages live in a 10-second HttpOnly cookie, so a crafted URL can never inject page text.
export async function back(path: string, kind: 'ok' | 'err', msg: string): Promise<never> {
  ;(await cookies()).set('flash', `${kind}:${msg}`, { maxAge: 10, httpOnly: true, sameSite: 'lax', path: '/' })
  redirect(path)
}

export async function session() {
  const sb = await createClient()
  const { data: { user } } = await sb.auth.getUser()
  if (user && !(await hasFreshCaptchaVerification(sb, user.id))) redirect('/captcha')
  return { sb, user }
}
