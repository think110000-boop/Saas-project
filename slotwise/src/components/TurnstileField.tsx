'use client'

import Script from 'next/script'
import { useEffect, useId, useRef, useState } from 'react'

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

export default function TurnstileField({ siteKey }: { siteKey: string }) {
  const id = useId()
  const container = useRef<HTMLDivElement>(null)
  const widgetId = useRef<string | null>(null)
  const [ready, setReady] = useState(false)
  const [token, setToken] = useState('')

  useEffect(() => {
    if (!ready || !siteKey || !container.current || !window.turnstile) return
    try {
      widgetId.current = window.turnstile.render(container.current, {
        sitekey: siteKey,
        action: 'slotwise-auth',
        theme: 'auto',
        callback: (value) => setToken(value),
        'expired-callback': () => setToken(''),
        'error-callback': () => setToken(''),
      })
    } catch {
      setToken('')
    }
    return () => {
      if (widgetId.current && window.turnstile) window.turnstile.remove(widgetId.current)
      widgetId.current = null
    }
  }, [ready, siteKey])

  return (
    <div className="stack" style={{ gap: 6 }}>
      {siteKey ? (
        <>
          <Script
            src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"
            strategy="afterInteractive"
            onReady={() => setReady(true)}
            onError={() => setToken('')}
          />
          <div id={id} ref={container} aria-label="Human verification" />
          <input type="hidden" name="captchaToken" value={token} />
          <span className="mute small">Complete the human verification before continuing.</span>
        </>
      ) : (
        <p className="flash err" role="alert">Human verification is not configured. Sign-in is temporarily unavailable.</p>
      )}
    </div>
  )
}
