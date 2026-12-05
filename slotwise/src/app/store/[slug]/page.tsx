import Link from 'next/link'
import { notFound } from 'next/navigation'
import Flash from '@/components/Flash'
import { LocalTime, SlotPicker } from '@/components/client'
import { createClient, getStripe } from '@/lib/server'
import { MOCK_STORES } from '@/lib/mock-stores'
import { money } from '@/lib/util'
import { getStripeSecretKey } from '@/lib/integration-secrets'
import { bookSlot, buy, buyMockProduct } from '../../actions'

export default async function Store({ params, searchParams }: {
  params: Promise<{ slug: string }>
  searchParams: Promise<{ checkout?: string; session_id?: string }>
}) {
  const { slug } = await params
  const mockStore = MOCK_STORES.find((store) => store.slug === slug)

  if (mockStore) {
    const { checkout, session_id } = await searchParams
    let paymentConfirmed = false
    let sandboxReady = false
    try { sandboxReady = getStripeSecretKey().startsWith('rk_test_') } catch { /* fail closed */ }
    if (checkout === 'success' && session_id && sandboxReady) {
      try {
        const session = await getStripe().checkout.sessions.retrieve(session_id)
        const productId = session.metadata?.mock_product_id
        paymentConfirmed = session.livemode === false &&
          session.payment_status === 'paid' &&
          session.mode === 'payment' &&
          session.metadata?.checkout_type === 'slotwise_mock_store' &&
          session.metadata?.mock_store_slug === mockStore.slug &&
          !!productId &&
          mockStore.products.some((product) => product.id === productId) &&
          session.client_reference_id === `mock:${mockStore.slug}:${productId}`
      } catch {
        paymentConfirmed = false
      }
    }
    return (
      <main className="wrap" style={{ padding: '48px 24px' }}>
        <Link href="/stores" className="view">← All stores</Link>
        <div className="store-avatar" style={{ background: mockStore.tint, marginTop: 24 }} aria-hidden="true">{mockStore.icon}</div>
        <div className="kicker" style={{ marginTop: 18 }}>{mockStore.category} · {mockStore.city} · Demo shop</div>
        <h1 style={{ fontSize: 'clamp(34px,5vw,56px)' }}>{mockStore.name}</h1>
        <p className="lead" style={{ maxWidth: 680 }}>{mockStore.description}</p>
        {paymentConfirmed && <p className="flash ok" role="status">Payment completed in Stripe test mode. This is a demo order; no real product will be shipped.</p>}{checkout === 'cancelled' && <p className="flash" role="status">Checkout was cancelled. Your demo cart was not charged.</p>}
        <Flash />
        <section className="block">
          <div className="row" style={{ justifyContent: 'space-between', alignItems: 'end' }}>
            <div><div className="kicker">Shop collection</div><h2>Products</h2></div>
            <span className="mute small">{mockStore.products.length} sample products</span>
          </div>
          <div className="grid3">
            {mockStore.products.map((product) => (
              <article className="card" key={product.id}>
                <div className="store-avatar" style={{ background: mockStore.tint }} aria-hidden="true">{mockStore.icon}</div>
                <h3>{product.name}</h3>
                <p className="mute small">{product.description}</p>
                <div className="price">{money(product.amount, mockStore.currency)}</div>
                <form action={buyMockProduct} style={{ marginTop: 14 }}>
                  <input type="hidden" name="slug" value={mockStore.slug} />
                  <input type="hidden" name="product" value={product.id} />
                  <button className="btn sm blue" type="submit">Buy</button>
                </form>
              </article>
            ))}
          </div>
        </section>
        <p className="mute small">Demo checkout only. All sample-store payments are processed by the Slotwise Stripe test account.</p>
      </main>
    )
  }

  const sb = await createClient()
  const { data: org } = await sb.from('organizations').select('id,name,currency').eq('slug', slug).eq('is_archived', false).maybeSingle()
  if (!org) notFound()

  const [{ data: products }, { data: services }] = await Promise.all([
    sb.from('products').select('id,name,description,amount_cents,stock_count').eq('org_id', org.id).eq('is_active', true).eq('is_archived', false).order('created_at'),
    sb.from('resources').select('id,name,description,amount_cents,slot_minutes').eq('org_id', org.id).eq('is_active', true).eq('is_archived', false).order('created_at'),
  ])
  const from = new Date(), to = new Date(Date.now() + 14 * 864e5)
  const taken = await Promise.all((services ?? []).map(async (s) => {
    const { data } = await sb.rpc('taken_slots', { p_resource: s.id, p_from: from.toISOString(), p_to: to.toISOString() })
    return (data ?? []) as { start_time: string; end_time: string }[]
  }))

  return (
    <main className="wrap" style={{ padding: '48px 24px' }}>
      <div className="kicker">{org.currency} store</div>
      <h1 style={{ fontSize: 'clamp(34px,5vw,56px)' }}>{org.name}</h1>
      <Flash />

      <section className="block">
        <h2>Products</h2>
        {products?.length ? (
          <div className="grid3">
            {products.map((p) => (
              <article className="card" key={p.id}>
                <h3>{p.name}</h3>
                <p className="mute small">{p.description}</p>
                <div className="price">{money(p.amount_cents, org.currency)}</div>
                <form action={buy} className="row" style={{ marginTop: 14 }}>
                  <input type="hidden" name="org_id" value={org.id} /><input type="hidden" name="slug" value={slug} /><input type="hidden" name="product" value={p.id} />
                  <input name="qty" type="number" min={1} max={Math.min(20, p.stock_count)} defaultValue={1} style={{ width: 72 }} disabled={p.stock_count < 1} />
                  <button className="btn sm blue" disabled={p.stock_count < 1}>{p.stock_count < 1 ? 'Sold out' : 'Buy'}</button>
                </form>
              </article>
            ))}
          </div>
        ) : <p className="empty">No products yet.</p>}
      </section>

      <section className="block">
        <h2>Book a service</h2>
        {services?.length ? (
          <div className="grid3">
            {services.map((s, i) => (
              <article className="card" key={s.id}>
                <h3>{s.name}</h3>
                <p className="mute small">{s.description} · {s.slot_minutes} min</p>
                <div className="price">{money(s.amount_cents, org.currency)}</div>
                <div style={{ margin: '14px 0' }}><SlotPicker action={bookSlot} resource={s.id} slug={slug} /></div>
                {taken[i].length > 0 && (
                  <div className="small mute">Already taken: {taken[i].slice(0, 4).map((t) => <div key={t.start_time}><LocalTime iso={t.start_time} /></div>)}</div>
                )}
              </article>
            ))}
          </div>
        ) : <p className="empty">No services yet.</p>}
      </section>
    </main>
  )
}
