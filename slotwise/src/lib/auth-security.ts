import 'server-only'
import { createHmac } from 'node:crypto'
import { createAdmin, createClient } from '@/lib/server'
import {
  getAuthRateLimitSecret,
  getTurnstileAllowedHostnames,
  getTurnstileSecretKey,
  isSupabaseAuthCaptchaEnabled,
} from '@/lib/integration-secrets'

const CAPTCHA_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'

function authPepper() {
  const configured = getAuthRateLimitSecret()
  if (!configured || configured.length < 32) throw new Error('Authentication rate-limit secret is not configured')
  return configured
}

/** HMAC prevents a database reader from cheaply reversing email addresses from the lockout index. */
export function authIdentityHash(email: string) {
  return createHmac('sha256', authPepper()).update(email.trim().toLowerCase()).digest('hex')
}

export async function verifyAuthHuman(token: string) {
  const secret = getTurnstileSecretKey()
  const allowedHosts = new Set(getTurnstileAllowedHostnames())
  if (!secret || allowedHosts.size === 0 || !token || token.length > 2048) return false

  try {
    const form = new URLSearchParams({ secret, response: token })
    const response = await fetch(CAPTCHA_VERIFY_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form,
      cache: 'no-store',
      signal: AbortSignal.timeout(5000),
    })
    if (!response.ok) return false
    const result = await response.json() as {
      success?: boolean
      hostname?: string
      action?: string
      challenge_ts?: string
    }
    if (!result.success || !allowedHosts.has((result.hostname ?? '').toLowerCase()) || result.action !== 'slotwise-auth' || !result.challenge_ts) return false
    const age = Date.now() - Date.parse(result.challenge_ts)
    return Number.isFinite(age) && age >= -30_000 && age <= 5 * 60_000
  } catch {
    return false
  }
}

/** A single server-side verifier shared by actions and sensitive API handlers. */
export async function hasFreshCaptchaVerification(
  sb: Awaited<ReturnType<typeof createClient>>,
  userId: string,
): Promise<boolean> {
  const { data, error } = await sb
    .from('member_profiles')
    .select('captcha_verified_at')
    .eq('user_id', userId)
    .maybeSingle()
  const verifiedAt = data?.captcha_verified_at ? Date.parse(data.captcha_verified_at) : NaN
  return !error && Number.isFinite(verifiedAt) &&
    verifiedAt <= Date.now() && Date.now() - verifiedAt < 24 * 60 * 60 * 1000
}

export async function reserveAuthLoginAttempt(emailHash: string) {
  let data: any = null
  let error: any = null
  try { ({ data, error } = await createAdmin().rpc('auth_login_reserve', { p_email_hash: emailHash })) }
  catch { error = new Error('Authentication security store unavailable') }
  if (error) {
    if (process.env.NODE_ENV === 'development') return { allowed: true, retryAfter: 0 }
    return { allowed: false, retryAfter: 60 }
  }
  const row = Array.isArray(data) ? data[0] : data
  if (!row || typeof row.locked !== 'boolean') return { allowed: false, retryAfter: 60 }
  return {
    allowed: row.locked === false,
    retryAfter: Math.max(0, Number(row.retry_after_seconds ?? 0)),
  }
}

export async function recordAuthLoginFailure(emailHash: string) {
  const { error } = await createAdmin().rpc('auth_login_failure', { p_email_hash: emailHash })
  if (error && process.env.NODE_ENV !== 'development') throw new Error('Authentication security store unavailable')
}

export async function releaseAuthLoginAttempt(emailHash: string) {
  const { error } = await createAdmin().rpc('auth_login_release', { p_email_hash: emailHash })
  if (error && process.env.NODE_ENV !== 'development') throw new Error('Authentication security store unavailable')
}

export async function clearAuthLoginFailures(emailHash: string) {
  const { error } = await createAdmin().rpc('auth_login_clear', { p_email_hash: emailHash })
  if (error && process.env.NODE_ENV !== 'development') throw new Error('Authentication security store unavailable')
}

export function getSupabaseAuthCaptchaToken(formData: FormData) {
  if (!isSupabaseAuthCaptchaEnabled()) return null
  const token = String(formData.get('captchaToken') ?? '')
  return token && token.length <= 2048 ? token : null
}

/** Google OAuth does not accept Supabase's captchaToken parameter, so verify its token directly. */
export async function requireAuthCaptcha(formData: FormData) {
  const token = String(formData.get('captchaToken') ?? '')
  return verifyAuthHuman(token)
}
