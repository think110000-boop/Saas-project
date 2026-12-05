import { redirect } from 'next/navigation'
import CaptchaGate from '@/components/CaptchaGate'
import { createClient } from '@/lib/server'
import { safeNext } from '@/lib/util'
import { getTurnstileSiteKey } from '@/lib/integration-secrets'

export const metadata = {
  title: 'Human verification · slotwise.',
  robots: { index: false, follow: false },
}

export default async function CaptchaPage({ searchParams }: {
  searchParams: Promise<{ next?: string }>
}) {
  const params = await searchParams
  const next = safeNext(params.next, '/booking')
  const sb = await createClient()
  const { data: { user } } = await sb.auth.getUser()
  if (!user) redirect(`/login?next=${encodeURIComponent(next)}`)

  const { data: profile, error } = await sb
    .from('member_profiles')
    .select('captcha_verified_at')
    .eq('user_id', user.id)
    .maybeSingle()

  const verifiedAt = profile?.captcha_verified_at ? Date.parse(profile.captcha_verified_at) : NaN
  if (!error && Number.isFinite(verifiedAt) && verifiedAt <= Date.now() &&
      Date.now() - verifiedAt < 24 * 60 * 60 * 1000) redirect(next)

  return <CaptchaGate siteKey={getTurnstileSiteKey()} next={next} />
}
