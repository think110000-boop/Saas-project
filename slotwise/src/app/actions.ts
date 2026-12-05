'use server'

import { redirect } from 'next/navigation'
import { z } from 'zod'
import { back, explain, session } from '@/lib/act'
import { createAdmin, createClient, getStripe } from '@/lib/server'
import { MOCK_STORES } from '@/lib/mock-stores'
import { safeNext, toCents } from '@/lib/util'
import { getSiteUrl, getStripePriceId, getStripeSecretKey, getStripeWebhookSecret } from '@/lib/integration-secrets'
import { authIdentityHash, reserveAuthLoginAttempt, clearAuthLoginFailures, recordAuthLoginFailure, releaseAuthLoginAttempt, requireAuthCaptcha, getSupabaseAuthCaptchaToken } from '@/lib/auth-security'

const SITE = () => getSiteUrl()
const uuid = z.string().uuid()

const slugOf = (fd: FormData) => {
  const s = String(fd.get('slug') ?? '')
  return /^[a-z0-9-]{3,40}$/.test(s) ? s : ''
}
const dash = (fd: FormData) => `/dashboard?org=${slugOf(fd)}`

async function hasRole(sb: Awaited<ReturnType<typeof createClient>>, org: string, ...roles: string[]) {
  const { data } = await sb.rpc('org_role_of', { p_org: org })
  return roles.includes(data)
}

async function stripeQuota(userId: string, action: 'checkout' | 'refund') {
  try {
    const { data, error } = await createAdmin().rpc('consume_stripe_quota', {
      p_user_id: userId,
      p_action: action,
    })
    return !error && data === 'allowed'
  } catch {
    return false
  }
}

/** An RLS-filtered UPDATE that touches 0 rows is a permission failure, not a success. */
async function changed(q: PromiseLike<{ data: unknown[] | null; error: { code?: string; message: string } | null }>, fd: FormData, okMsg: string) {
  const { data, error } = await q
  if (error) return back(dash(fd), 'err', explain(error))
  if (!data?.length) return back(dash(fd), 'err', 'You do not have permission for that.')
  return back(dash(fd), 'ok', okMsg)
}

// ───────────── auth ─────────────
const email = z.string().trim().toLowerCase().email().max(254)

export async function googleSignIn(fd: FormData) {
  const next = safeNext(fd.get('next'), '/booking')
  const site = SITE()
  if (!site) return back(`/login?next=${encodeURIComponent(next)}`, 'err', 'Sign-in is not configured for this environment.')
  if (!(await requireAuthCaptcha(fd))) return back(`/login?next=${encodeURIComponent(next)}`, 'err', 'Complete human verification before continuing.')
  const sb = await createClient()
  const { data, error } = await sb.auth.signInWithOAuth({
    provider: 'google',
    options: { redirectTo: `${site}/auth/callback?next=${encodeURIComponent(next)}` },
  })
  if (error || !data.url) return back(`/login?next=${encodeURIComponent(next)}`, 'err', 'Google sign-in is unavailable right now. Please try again.')
  redirect(data.url)
}

export async function signIn(fd: FormData) {
  const next = safeNext(fd.get('next'), '/booking')
  const here = `/login?next=${encodeURIComponent(next)}`
  const p = z.object({ email, password: z.string().min(1).max(72) }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(here, 'err', 'Enter a valid email and password.')
  const captchaToken = getSupabaseAuthCaptchaToken(fd)
  if (!captchaToken) return back(here, 'err', 'Human verification is unavailable. Please try again later.')

  const identityHash = authIdentityHash(p.data.email)
  const status = await reserveAuthLoginAttempt(identityHash)
  if (!status.allowed) return back(here, 'err', 'Sign-in could not be completed. Check your details or try again later.')

  const sb = await createClient()
  let signInError: { code?: string } | null = null
  try {
    const result = await sb.auth.signInWithPassword({ ...p.data, options: { captchaToken } })
    signInError = result.error
  } catch {
    try { await releaseAuthLoginAttempt(identityHash) } catch {
      return back(here, 'err', 'Sign-in is temporarily unavailable. Please try again later.')
    }
    return back(here, 'err', 'Sign-in could not be completed. Please try again later.')
  }

  if (signInError) {
    if (signInError.code === 'invalid_credentials') {
      try {
        await recordAuthLoginFailure(identityHash)
      } catch {
        return back(here, 'err', 'Sign-in is temporarily unavailable. Please try again later.')
      }
      return back(here, 'err', 'Sign-in could not be completed. Check your details or try again later.')
    }
    // Provider outages, CAPTCHA errors, and account-state errors do not count as bad passwords.
    try { await releaseAuthLoginAttempt(identityHash) } catch {
      return back(here, 'err', 'Sign-in is temporarily unavailable. Please try again later.')
    }
    return back(here, 'err', 'Sign-in could not be completed. Check your details or try again later.')
  }

  try {
    await clearAuthLoginFailures(identityHash)
  } catch {
    await sb.auth.signOut()
    return back(here, 'err', 'Sign-in is temporarily unavailable. Please try again later.')
  }
  redirect(next)
}

export async function signUp(fd: FormData) {
  const next = safeNext(fd.get('next'), '/booking')
  const here = `/login?mode=signup&next=${encodeURIComponent(next)}`
  const site = SITE()
  if (!site) return back(here, 'err', 'Sign-up is not configured for this environment.')
  const p = z.object({ email, password: z.string().min(12).max(72) }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(here, 'err', 'Use a valid email and a password between 12 and 72 characters.')
  const captchaToken = getSupabaseAuthCaptchaToken(fd)
  if (!captchaToken) return back(here, 'err', 'Human verification is unavailable. Please try again later.')

  const sb = await createClient()
  const { data, error } = await sb.auth.signUp({
    ...p.data,
    options: { emailRedirectTo: `${site}/auth/callback?next=${encodeURIComponent(next)}`, captchaToken },
  })
  if (error) return back(here, 'err', 'Could not create that account. Check the details or try again later.')

  // Never leave an unverified email with an active application session.
  if (data.session && !data.user?.email_confirmed_at) {
    await sb.auth.signOut()
    return back(here, 'ok', 'Check your inbox and verify your email before signing in.')
  }
  if (data.session && data.user?.email_confirmed_at) redirect(next)
  return back(here, 'ok', 'Check your inbox to confirm your email before signing in.')
}

export async function signOut() {
  const sb = await createClient()
  await sb.auth.signOut()
  redirect('/')
}

// ───────────── storefront ─────────────
export async function buyMockProduct(fd: FormData) {
  const slug = String(fd.get('slug') ?? '')
  const productId = String(fd.get('product') ?? '')
  const store = MOCK_STORES.find((item) => item.slug === slug)
  const product = store?.products.find((item) => item.id === productId)
  const here = store ? `/store/${store.slug}` : '/stores'
  if (!store || !product) return back('/stores', 'err', 'That sample product is unavailable.')

  const { user } = await session()
  if (!user) return back(`/login?next=${encodeURIComponent(here)}`, 'err', 'Sign in to buy a demo product.')

  // Demo storefronts are deliberately locked to the Slotwise platform's Stripe TEST account.
  // Never create a sample-store Checkout Session using a live-mode secret.
  let sandboxKeyReady = false
  try { sandboxKeyReady = getStripeSecretKey().startsWith('rk_test_') } catch { /* fail closed */ }
  const site = SITE()
  if (process.env.STRIPE_MOCK_CHECKOUT_ENABLED !== 'true' || !sandboxKeyReady || !site) {
    return back(here, 'err', 'Demo checkout is not configured. Add the Slotwise Stripe test key and enable mock checkout.')
  }
  if (!(await stripeQuota(user.id, 'checkout'))) {
    return back(here, 'err', 'Too many checkout attempts. Please wait and try again.')
  }

  try {
    const checkout = await getStripe().checkout.sessions.create({
      mode: 'payment',
      customer_email: user.email,
      client_reference_id: `mock:${store.slug}:${product.id}`,
      metadata: {
        checkout_type: 'slotwise_mock_store',
        mock_store_slug: store.slug,
        mock_product_id: product.id,
        buyer_user_id: user.id,
      },
      line_items: [{
        quantity: 1,
        price_data: {
          currency: store.currency.toLowerCase(),
          unit_amount: product.amount,
          product_data: { name: `${store.name} — ${product.name}`, description: product.description },
        },
      }],
      success_url: `${site}${here}?checkout=success&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${site}${here}?checkout=cancelled`,
    })
    if (!checkout.url) return back(here, 'err', 'Stripe did not return a checkout link.')
    redirect(checkout.url)
  } catch (error) {
    // Next.js redirect() throws a control-flow error; allow that redirect to reach the framework.
    if (error && typeof error === 'object' && 'digest' in error && String((error as { digest?: string }).digest).startsWith('NEXT_REDIRECT')) throw error
    return back(here, 'err', 'Stripe test checkout could not be started. Check the test key and account currency settings.')
  }
}

export async function buy(fd: FormData) {
  const here = `/store/${slugOf(fd)}`
  const p = z.object({ org_id: uuid, product: uuid, qty: z.coerce.number().int().min(1).max(20) }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(here, 'err', 'Invalid request.')
  const { sb, user } = await session()
  if (!user) return back(`/login?next=${encodeURIComponent(here)}`, 'err', 'Sign in to check out.')

  // Validate the selected environment's payment and webhook credentials before reserving stock.
  try { getStripeSecretKey(); getStripeWebhookSecret() } catch {
    return back(here, 'err', 'Secure checkout is not configured for this environment.')
  }
  const site = SITE()
  if (!site) return back(here, 'err', 'Checkout is not configured for this environment.')
  if (!(await stripeQuota(user.id, 'checkout'))) {
    return back(here, 'err', 'Too many checkout attempts. Please wait and try again.')
  }

  // Stock is reserved and the price is read inside one DB transaction.
  const { data: orderId, error } = await createAdmin().rpc('check_and_reserve_inventory', {
    p_org: p.data.org_id, p_items: [{ product_id: p.data.product, qty: p.data.qty }], p_user: user.id,
  })
  if (error) return back(here, 'err', explain(error))

  let url: string | null = null
  try {
    const { data: order } = await createAdmin().from('orders').select('currency, order_items(quantity, unit_cents, products(name))').eq('id', orderId).eq('user_id', user.id).single()
    const s = await getStripe().checkout.sessions.create({
      mode: 'payment',
      client_reference_id: orderId,
      metadata: { order_id: orderId },
      customer_email: user.email,
      expires_at: Math.floor(Date.now() / 1000) + 1800,
      line_items: order!.order_items.map((i: any) => ({
        quantity: i.quantity,
        price_data: { currency: order!.currency.toLowerCase(), unit_amount: i.unit_cents, product_data: { name: i.products?.name ?? 'Item' } },
      })),
      success_url: `${site}${here}`,
      cancel_url: `${site}${here}`,
    })
    const { data: saved, error: saveError } = await createAdmin().from('orders')
      .update({ stripe_session_id: s.id }).eq('id', orderId).eq('user_id', user.id).eq('status', 'pending').select('id').maybeSingle()
    if (saveError || !saved) {
      await getStripe().checkout.sessions.expire(s.id).catch(() => undefined)
      throw new Error('Could not safely bind checkout session to order')
    }
    url = s.url
  } catch {
    await createAdmin().rpc('cancel_pending_order', { p_order: orderId }) // give the stock back
  }
  if (!url) return back(here, 'err', 'Checkout is unavailable right now.')
  redirect(url)
}

export async function bookSlot(fd: FormData) {
  const here = `/store/${slugOf(fd)}`
  const p = z.object({ resource: uuid, start: z.iso.datetime() }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(here, 'err', 'Pick a valid time.')
  const { sb, user } = await session()
  if (!user) return back(`/login?next=${encodeURIComponent(here)}`, 'err', 'Sign in to book.')
  const { error } = await sb.rpc('book_slot', { p_resource: p.data.resource, p_start: p.data.start })
  if (error) return back(here, 'err', explain(error))
  return back(here, 'ok', 'Request sent. The store will confirm it shortly.')
}

// ───────────── dashboard (RLS is the real gatekeeper; these only shape requests) ─────────────
export async function createStore(fd: FormData) {
  const p = z.object({
    name: z.string().trim().min(2).max(80),
    slug: z.string().regex(/^[a-z0-9-]{3,40}$/),
    currency: z.enum(['USD', 'EUR', 'GBP', 'INR']),
  }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back('/dashboard', 'err', 'Name 2+ chars, URL slug 3-40 lowercase letters, digits or dashes.')
  const { sb } = await session()
  const { error } = await sb.rpc('create_organization', { p_name: p.data.name, p_slug: p.data.slug, p_currency: p.data.currency })
  if (error) return back('/dashboard', 'err', explain(error))
  redirect(`/dashboard?org=${p.data.slug}`)
}

const item = z.object({
  org_id: uuid,
  name: z.string().trim().min(1).max(120),
  description: z.string().trim().max(500).optional(),
  price: z.string(),
  stock: z.coerce.number().int().min(0).max(1_000_000).default(0),
  minutes: z.coerce.number().int().min(15).max(480).default(60),
})

async function addItem(fd: FormData, table: 'products' | 'resources') {
  const p = item.safeParse(Object.fromEntries(fd))
  const cents = p.success ? toCents(p.data.price) : null
  if (!p.success || cents === null) return back(dash(fd), 'err', 'Check the name and price (e.g. 12.50).')
  const { sb } = await session()
  const row = { org_id: p.data.org_id, name: p.data.name, description: p.data.description || null, amount_cents: cents }
  const { error } = await sb.from(table).insert(table === 'products' ? { ...row, stock_count: p.data.stock } : { ...row, slot_minutes: p.data.minutes })
  if (error) return back(dash(fd), 'err', explain(error))
  return back(dash(fd), 'ok', 'Published.')
}
export async function addProduct(fd: FormData) {
  return addItem(fd, 'products')
}
export async function addResource(fd: FormData) {
  return addItem(fd, 'resources')
}

export async function archive(fd: FormData) {
  const p = z.object({ table: z.enum(['products', 'resources']), id: uuid }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(dash(fd), 'err', 'Invalid request.')
  const { sb } = await session()
  return changed(sb.from(p.data.table).update({ is_archived: true, is_active: false }).eq('id', p.data.id).select('id'), fd, 'Archived. Records are never hard-deleted.')
}

export async function setBooking(fd: FormData) {
  const p = z.object({ id: uuid, status: z.enum(['confirmed', 'canceled']) }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(dash(fd), 'err', 'Invalid request.')
  const { sb } = await session()
  return changed(sb.from('bookings').update({ status: p.data.status }).eq('id', p.data.id).select('id'), fd, `Booking ${p.data.status}.`)
}

export async function setOrder(fd: FormData) {
  const p = z.object({ id: uuid, op: z.enum(['fulfill', 'refund']) }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(dash(fd), 'err', 'Invalid request.')
  const { sb, user } = await session()
  if (!user) return back(dash(fd), 'err', 'Sign in to manage this order.')
  const { data: o } = await sb.from('orders').select('org_id, status').eq('id', p.data.id).maybeSingle()
  // Order status is finance-critical: only this store's verified owner or the Stripe webhook may change it.
  if (!o || !(await hasRole(sb, o.org_id, 'owner'))) return back(dash(fd), 'err', 'You do not have permission for that.')

  if (p.data.op === 'fulfill') {
    if (o.status !== 'paid') return back(dash(fd), 'err', 'Only paid orders can be fulfilled.')
    return changed(
      createAdmin().from('orders').update({ status: 'fulfilled' }).eq('id', p.data.id).eq('status', 'paid').select('id'),
      fd,
      'Marked fulfilled.',
    )
  }

  if (!['paid', 'fulfilled'].includes(o.status)) return back(dash(fd), 'err', 'Only paid orders can be refunded.')
  const { data: payment } = await createAdmin().from('orders').select('stripe_payment_intent').eq('id', p.data.id).eq('org_id', o.org_id).maybeSingle()
  if (!payment?.stripe_payment_intent) return back(dash(fd), 'err', 'This order has no refundable Stripe payment.')
  if (!(await stripeQuota(user.id, 'refund'))) {
    return back(dash(fd), 'err', 'Too many refund attempts. Please wait and try again.')
  }
  try {
    await getStripe().refunds.create({ payment_intent: payment.stripe_payment_intent }, { idempotencyKey: `refund-${p.data.id}` })
  } catch {
    return back(dash(fd), 'err', 'Stripe could not process the refund.')
  }
  return changed(
    createAdmin().from('orders').update({ status: 'refunded' }).eq('id', p.data.id).in('status', ['paid', 'fulfilled']).select('id'),
    fd,
    'Refunded.',
  )
}

export async function upgrade(fd: FormData) {
  const p = z.object({ org_id: uuid, plan: z.enum(['pro', 'enterprise']) }).safeParse(Object.fromEntries(fd))
  if (!p.success) return back(dash(fd), 'err', 'Invalid request.')
  const { sb, user } = await session()
  if (!user || !(await hasRole(sb, p.data.org_id, 'owner'))) return back(dash(fd), 'err', 'Only owners manage billing.')
  let price = ''
  let billingReady = false
  try {
    price = getStripePriceId(p.data.plan)
    getStripeSecretKey()
    getStripeWebhookSecret()
    billingReady = !!price && !!SITE()
  } catch { /* missing or wrong-mode credentials disable billing */ }
  if (!billingReady) {
    return back(dash(fd), 'err', 'Test billing is not fully configured yet. Please try again later.')
  }
  if (!(await stripeQuota(user.id, 'checkout'))) {
    return back(dash(fd), 'err', 'Too many checkout attempts. Please wait and try again.')
  }

  let checkoutUrl: string | null = null
  try {
    const { data: sub } = await createAdmin().from('subscriptions').select('stripe_customer_id').eq('org_id', p.data.org_id).maybeSingle()
    const checkout = await getStripe().checkout.sessions.create({
      mode: 'subscription',
      line_items: [{ price, quantity: 1 }],
      customer: sub?.stripe_customer_id ?? undefined,
      customer_email: sub?.stripe_customer_id ? undefined : user.email,
      subscription_data: { metadata: { org_id: p.data.org_id } }, // the webhook finds the store through this
      success_url: `${SITE()}${dash(fd)}`,
      cancel_url: `${SITE()}${dash(fd)}`,
    })
    checkoutUrl = checkout.url
  } catch {
    return back(dash(fd), 'err', 'Secure checkout could not be started. Please try again later.')
  }
  if (!checkoutUrl) return back(dash(fd), 'err', 'Secure checkout could not be started. Please try again later.')
  redirect(checkoutUrl)
}
