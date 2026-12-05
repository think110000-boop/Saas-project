'use client'

import { useEffect, useRef, useState } from 'react'
import Script from 'next/script'

declare global {
  interface Window {
    turnstile?: {
      render: (container: HTMLElement, options: {
        sitekey: string
        action: string
        callback: (token: string) => void
        'error-callback'?: () => void
        'expired-callback'?: () => void
        theme?: 'light' | 'dark' | 'auto'
      }) => string
      remove: (widgetId: string) => void
      reset: (widgetId: string) => void
    }
  }
}

export default function CaptchaGate({ siteKey, next }: { siteKey: string; next: string }) {
  const container = useRef<HTMLDivElement>(null)
  const widgetId = useRef<string | null>(null)
  const busyRef = useRef(false)
  const [scriptReady, setScriptReady] = useState(false)
  const [message, setMessage] = useState('Complete the check to continue.')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!siteKey) {
      setMessage('Human verification is not configured. Please try again later.')
      return
    }
    if (!scriptReady || !container.current || !window.turnstile || widgetId.current) return

    try {
      widgetId.current = window.turnstile.render(container.current, {
        sitekey: siteKey,
        action: 'slotwise_access',
        theme: 'auto',
        callback: async (token) => {
          if (busyRef.current) return
          busyRef.current = true
          setBusy(true)
          setMessage('Checking your verification…')
          try {
            const response = await fetch('/api/captcha/verify', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ token }),
              cache: 'no-store',
            })
            const result = await response.json().catch(() => ({}))
            if (!response.ok || result.verified !== true) {
              setMessage(result.error ?? 'Verification failed. Please try again.')
              if (widgetId.current) window.turnstile?.reset(widgetId.current)
              busyRef.current = false
              setBusy(false)
              return
            }
            window.location.assign(next)
          } catch {
            setMessage('Could not reach the verification service. Please try again.')
            busyRef.current = false
            setBusy(false)
            if (widgetId.current) window.turnstile?.reset(widgetId.current)
          }
        },
        'error-callback': () => {
          setMessage('Verification failed to load. Refresh and try again.')
          busyRef.current = false
          setBusy(false)
        },
        'expired-callback': () => {
          setMessage('The check expired. Please complete it again.')
          busyRef.current = false
          setBusy(false)
        },
      })
    } catch {
      setMessage('Verification could not be loaded. Refresh and try again.')
    }

    return () => {
      if (widgetId.current) window.turnstile?.remove(widgetId.current)
      widgetId.current = null
      busyRef.current = false
    }
  }, [scriptReady, siteKey, next])

  return (
    <section className="auth-form" style={{ minHeight: '100vh', display: 'grid', placeItems: 'center' }}>
      <div className="card stack" style={{ width: 'min(100%, 440px)', padding: 28 }}>
        <div className="eyebrow">One quick security check</div>
        <h1 style={{ margin: 0 }}>Verify you’re human.</h1>
        <p className="mute">Complete this check before entering Slotwise. Verification is valid for 24 hours.</p>
        {siteKey ? (
          <>
            <Script
              src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"
              strategy="afterInteractive"
              onReady={() => setScriptReady(true)}
              onError={() => setMessage('Verification failed to load. Refresh and try again.')}
            />
            <div ref={container} aria-label="Cloudflare human verification" />
          </>
        ) : null}
        <p className="small" role="status" aria-live="polite">{message}</p>
        {busy && <p className="small mute">Please wait…</p>}
        <form action="/auth/signout" method="post">
          <button className="view" type="submit">Use another account</button>
        </form>
      </div>
    </section>
  )
}
