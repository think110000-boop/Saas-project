import type Stripe from 'stripe'
import { createAdmin, getStripe } from '@/lib/server'
import { protectIncoming } from '@/lib/arcjet'
import { getStripePriceId, getStripeWebhookSecret } from '@/lib/integration-secrets'
import { readBoundedText } from '@/lib/request-body'

export const runtime = 'nodejs'

// Stripe subscription state -> our 3 states. The browser can never write these: the table has no client privileges.
const STATUS: Record<string, 'active' | 'past_due' | 'canceled'> = {
  active: 'active', trialing: 'active', past_due: 'past_due', unpaid: 'past_due', paused: 'past_due',
  canceled: 'canceled', incomplete_expired: 'canceled',
}

async function must(q: PromiseLike<{ error: { message: string } | null }>) {
  const { error } = await q
  if (error) throw new Error(error.message)
}

export async function POST(req: Request) {
  const protection = await protectIncoming(req, 'webhook')
  if (!protection.allowed) return new Response('webhook temporarily unavailable', { status: protection.status })

  // 1. Authenticate the sender: HMAC over the RAW body with the selected environment's endpoint secret.
  const sig = req.headers.get('stripe-signature')
  if (!sig) return new Response('missing signature', { status: 400 })
  let stripe: ReturnType<typeof getStripe>
  let webhookSecret: string
  try {
    stripe = getStripe()
    webhookSecret = getStripeWebhookSecret()
  } catch {
    return new Response('webhook not configured', { status: 503 })
  }
  let event: Stripe.Event
  try {
    const rawBody = await readBoundedText(req, 1_048_576)
    if (!rawBody) return new Response('invalid payload', { status: 400 })
    event = stripe.webhooks.constructEvent(rawBody, sig, webhookSecret)
  } catch {
    return new Response('invalid signature', { status: 400 })
  }
  if (event.livemode) return new Response('live Stripe events are not accepted', { status: 400 })

  // 2. Idempotency: each event id is processed once.
  const db = createAdmin() // 3. Only now do we use the service role to write.
  const seen = await db.from('stripe_events').insert({ id: event.id })
  if (seen.error?.code === '23505') return Response.json({ duplicate: true })
  if (seen.error) return new Response('db error', { status: 500 })

  try {
    switch (event.type) {
      case 'checkout.session.completed':
      case 'checkout.session.async_payment_succeeded': {
        const s = event.data.object as Stripe.Checkout.Session
        if (s.mode === 'payment' && s.payment_status === 'paid' && s.metadata?.order_id &&
            s.client_reference_id === s.metadata.order_id && s.currency) {
          const pi = typeof s.payment_intent === 'string' ? s.payment_intent : s.payment_intent?.id ?? null
          if (!pi) throw new Error('Paid checkout session has no payment intent')
          const paid = await db.from('orders').update({ status: 'paid', stripe_payment_intent: pi })
            .eq('id', s.metadata.order_id)
            .eq('stripe_session_id', s.id)
            .eq('status', 'pending')
            .eq('currency', s.currency.toUpperCase())
            .eq('total_cents', s.amount_total ?? -1)
            .select('id').maybeSingle()
          if (paid.error) throw new Error('Could not mark verified payment as paid')
          if (!paid.data) {
            const existing = await db.from('orders').select('id,status,stripe_payment_intent')
              .eq('id', s.metadata.order_id).eq('stripe_session_id', s.id).maybeSingle()
            if (existing.error || !existing.data ||
                !['paid', 'fulfilled'].includes(existing.data.status) ||
                existing.data.stripe_payment_intent !== pi) {
              throw new Error('Paid Checkout Session does not match a pending stored order')
            }
          }
        }
        break
      }
      case 'checkout.session.expired':
      case 'checkout.session.async_payment_failed': {
        const s = event.data.object as Stripe.Checkout.Session
        if (s.metadata?.order_id) await must(db.rpc('cancel_pending_order', { p_order: s.metadata.order_id, p_session_id: s.id }))
        break
      }
      case 'customer.subscription.created':
      case 'customer.subscription.updated':
      case 'customer.subscription.deleted': {
        const sub = event.data.object as Stripe.Subscription
        const orgId = sub.metadata?.org_id
        const status = event.type === 'customer.subscription.deleted' ? 'canceled' : STATUS[sub.status]
        if (!orgId || !status) break
        const price = sub.items.data[0]?.price.id
        let proPrice = ''
        let enterprisePrice = ''
        try {
          proPrice = getStripePriceId('pro')
          enterprisePrice = getStripePriceId('enterprise')
        } catch { /* missing selected-mode prices cannot activate a paid plan */ }
        const plan = price === enterprisePrice ? 'enterprise' : price === proPrice ? 'pro' : undefined
        await must(db.from('subscriptions').update({
          status, ...(plan && { plan }),
          stripe_subscription_id: sub.id,
          stripe_customer_id: typeof sub.customer === 'string' ? sub.customer : sub.customer.id,
          updated_at: new Date().toISOString(),
        }).eq('org_id', orgId))
        break
      }
    }
  } catch {
    await db.from('stripe_events').delete().eq('id', event.id) // let Stripe retry
    return new Response('handler error', { status: 500 })
  }
  return Response.json({ received: true })
}
