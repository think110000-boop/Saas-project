import Link from 'next/link'
import Flash from '@/components/Flash'
import { safeNext } from '@/lib/util'
import TurnstileField from '@/components/TurnstileField'
import { googleSignIn, signIn, signUp } from '../actions'
import { getTurnstileSiteKey } from '@/lib/integration-secrets'

export const metadata = { title: 'Sign in · slotwise.' }

export default async function Login({ searchParams }: { searchParams: Promise<{ next?: string; mode?: string; oauth_error?: string }> }) {
  const sp = await searchParams
  const next = safeNext(sp.next, '/booking')
  const signup = sp.mode === 'signup'
  const q = (mode: string) => `/login?mode=${mode}&next=${encodeURIComponent(next)}`

  return (
    <div className="auth">
      <section className="auth-art">
        <div className="eyebrow">Welcome to slotwise.</div>
        <h1 className="display" style={{ fontSize: 'clamp(36px,4.4vw,58px)', margin: 0 }}>Book the right professional in minutes.</h1>
        <ul>
          <li>Search doctors, coaches and consultants</li>
          <li>Message, schedule and save profiles you like</li>
          <li>Mimi helps you write messages that sound professional</li>
        </ul>
      </section>

      <section className="auth-form">
        <div>
          <h2 style={{ margin: 0 }}>{signup ? 'Create your account' : 'Welcome back'}</h2>
          <p className="mute" style={{ margin: '6px 0 0' }}>{signup ? 'It takes less than a minute.' : 'Sign in to continue.'}</p>
          <div className="seg"><Link href={q('signin')} className={signup ? '' : 'on'}>Log in</Link><Link href={q('signup')} className={signup ? 'on' : ''}>Create account</Link></div>
          <Flash />
          {sp.oauth_error === 'google' && <p className="flash err" role="alert">Google sign-in could not be completed. Please try again or use email and password.</p>}
          <form action={googleSignIn} className="stack">
            <input type="hidden" name="next" value={next} />
            <TurnstileField siteKey={getTurnstileSiteKey()} />
            <button type="submit" className="btn" style={{ width: '100%', marginBottom: 4 }}>
              <svg aria-hidden="true" width="18" height="18" viewBox="0 0 48 48"><path fill="#4285F4" d="M43.6 24.5c0-1.4-.1-2.8-.4-4.1H24v7.8h11a9.4 9.4 0 0 1-4.1 6.2v5.1h6.6c3.9-3.6 6.1-8.9 6.1-15Z"/><path fill="#34A853" d="M24 44c5.5 0 10.1-1.8 13.5-4.8l-6.6-5.1c-1.8 1.2-4.1 2-6.9 2-5.3 0-9.8-3.6-11.4-8.4H5.8v5.3A20 20 0 0 0 24 44Z"/><path fill="#FBBC05" d="M12.6 27.7a12 12 0 0 1 0-7.4V15H5.8a20 20 0 0 0 0 18Z"/><path fill="#EA4335" d="M24 12.1c3 0 5.7 1 7.8 3.1l5.8-5.8C34.1 6.1 29.5 4 24 4A20 20 0 0 0 5.8 15l6.8 5.3c1.6-4.8 6.1-8.2 11.4-8.2Z"/></svg>
              Continue with Google
            </button>
          </form>
          <div className="mute small" style={{ display: 'flex', alignItems: 'center', gap: 12, margin: '12px 0' }}><span style={{ height: 1, background: 'var(--line)', flex: 1 }} /><span>or continue with email</span><span style={{ height: 1, background: 'var(--line)', flex: 1 }} /></div>
          <form action={signup ? signUp : signIn} className="stack">
            <input type="hidden" name="next" value={next} />
            <TurnstileField siteKey={getTurnstileSiteKey()} />
            <label className="field">Email<input name="email" type="email" placeholder="you@example.com" autoComplete="email" autoFocus required /></label>
            <label className="field">Password
              <input name="password" type="password" placeholder={signup ? 'At least 12 characters' : 'Your password'} minLength={signup ? 12 : 1} autoComplete={signup ? 'new-password' : 'current-password'} required />
            </label>
            <button className="btn blue" style={{ marginTop: 6 }}>{signup ? 'Create account' : 'Log in'}</button>
          </form>
          <p className="mute small" style={{ marginTop: 18 }}>By continuing you agree to our essential cookies. Analytics stay off unless you accept them.</p>
        </div>
      </section>
    </div>
  )
}
