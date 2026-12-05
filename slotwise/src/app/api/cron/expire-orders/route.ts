import { timingSafeEqual } from 'node:crypto'
import { createAdmin, getStripe } from '@/lib/server'
import { getCronSecret, getStripeSecretKey } from '@/lib/integration-secrets'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

function authorized(request: Request) {
  const secret = getCronSecret()
  const supplied = request.headers.get('authorization') ?? ''
  if (!secret || !supplied.startsWith('Bearer ')) return false
  const a = Buffer.from(supplied)
  const b = Buffer.from(`Bearer ${secret}`)
  return a.length === b.length && timingSafeEqual(a, b)
}

/** Release abandoned stock only after Stripe confirms the Checkout Session is expired. */
export async function GET(request: Request) {
  if (!authorized(request)) return new Response('unauthorized', { status: 401, headers: { 'Cache-Control': 'no-store' } })
  try { getStripeSecretKey() } catch { return Response.json({ error: 'payment service not configured' }, { status: 503 }) }

  const db = createAdmin()
  const now = new Date().toISOString()
  const { data: orders, error } = await db.from('orders')
    .select('id,stripe_session_id,expires_at')
    .eq('status', 'pending')
    .not('expires_at', 'is', null)
    .lte('expires_at', now)
    .order('expires_at', { ascending: true })
    .limit(50)

  if (error) return Response.json({ error: 'could not inspect expired reservations' }, { status: 500 })

  let released = 0
  let deferred = 0
  for (const order of orders ?? []) {
    if (order.stripe_session_id) {
      try {
        let checkout = await getStripe().checkout.sessions.retrieve(order.stripe_session_id)
        if (checkout.livemode || checkout.payment_status === 'paid') {
          deferred++
          continue
        }
        if (checkout.status === 'complete') {
          const paymentIntentId = typeof checkout.payment_intent === 'string'
            ? checkout.payment_intent
            : checkout.payment_intent?.id
          if (!paymentIntentId) { deferred++; continue }
          const intent = await getStripe().paymentIntents.retrieve(paymentIntentId)
          if (intent.status !== 'canceled') { deferred++; continue }
        } else if (checkout.status === 'open') {
          checkout = await getStripe().checkout.sessions.expire(order.stripe_session_id)
        }
        if (checkout.livemode || (checkout.status !== 'expired' && checkout.status !== 'complete')) {
          deferred++
          continue
        }
        if (checkout.payment_status === 'paid') { deferred++; continue }
      } catch {
        // If Stripe cannot be reached or status cannot be verified, keep the stock reserved.
        deferred++
        continue
      }
    }

    const { error: cancelError } = await db.rpc('cancel_pending_order', { p_order: order.id })
    if (cancelError) deferred++
    else released++
  }

  // Keep operational ledgers bounded; these rows contain identifiers, not customer payloads.
  await Promise.all([
    db.from('stripe_events').delete().lt('received_at', new Date(Date.now() - 90 * 864e5).toISOString()),
    db.from('shopify_webhook_events').delete().lt('received_at', new Date(Date.now() - 90 * 864e5).toISOString()),
    db.from('mimi_usage').delete().lt('created_at', new Date(Date.now() - 30 * 864e5).toISOString()),
    db.from('stripe_api_usage').delete().lt('created_at', new Date(Date.now() - 30 * 864e5).toISOString()),
    db.from('auth_login_attempts').delete().lt('updated_at', new Date(Date.now() - 30 * 864e5).toISOString()),
    db.from('shopify_oauth_states').delete().lt('expires_at', new Date(Date.now() - 864e5).toISOString()),
  ])

  return Response.json(
    { checked: orders?.length ?? 0, released, deferred },
    { headers: { 'Cache-Control': 'no-store' } },
  )
}
