import { NextRequest, NextResponse } from 'next/server'
import { createHmac, timingSafeEqual } from 'node:crypto'
import { createAdmin } from '@/lib/server'
import { protectIncoming } from '@/lib/arcjet'
import { getShopifyApiSecret } from '@/lib/integration-secrets'
import { isAllowedShopDomain } from '@/lib/shopify-crypto'
import { readBoundedText } from '@/lib/request-body'

export const runtime = 'nodejs'

const SUPPORTED_TOPICS = new Set([
  'app/uninstalled',
  'shop/redact',
  'customers/data_request',
  'customers/redact',
])

export async function POST(request: NextRequest) {
  const protection = await protectIncoming(request, 'webhook')
  if (!protection.allowed) {
    return NextResponse.json({ error: 'Webhook temporarily unavailable' }, { status: protection.status })
  }

  let secret = ''
  try { secret = getShopifyApiSecret() } catch {
    return NextResponse.json({ error: 'Webhook not configured' }, { status: 503 })
  }

  const signature = request.headers.get('x-shopify-hmac-sha256')
  const shop = request.headers.get('x-shopify-shop-domain')?.toLowerCase()
  const topic = request.headers.get('x-shopify-topic')
  const webhookId = request.headers.get('x-shopify-webhook-id')
  if (!secret || !signature || !shop || !topic || !webhookId ||
      !/^[A-Za-z0-9+/]{43}=$/.test(signature) ||
      webhookId.length < 1 || webhookId.length > 200 ||
      !isAllowedShopDomain(shop)) {
    return NextResponse.json({ error: 'Invalid webhook headers' }, { status: 400 })
  }

  const rawBody = await readBoundedText(request, 1_048_576)
  if (!rawBody) return NextResponse.json({ error: 'Invalid webhook payload' }, { status: 400 })

  const digest = createHmac('sha256', secret).update(rawBody, 'utf8').digest('base64')
  const received = Buffer.from(signature, 'base64')
  const expected = Buffer.from(digest, 'base64')
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    return NextResponse.json({ error: 'Invalid webhook signature' }, { status: 401 })
  }

  // Only topics configured for this app in the Shopify Dev Dashboard/app config are processed.
  // Customer data is not stored by this demo, so privacy topics are acknowledged without
  // exporting or retaining customer records.
  if (!SUPPORTED_TOPICS.has(topic)) return new NextResponse(null, { status: 200 })

  const { data, error } = await createAdmin().rpc('process_shopify_webhook', {
    p_webhook_id: webhookId,
    p_shop_domain: shop,
    p_topic: topic,
  })
  if (error || !['processed', 'duplicate'].includes(data)) {
    return NextResponse.json({ error: 'Webhook processing is temporarily unavailable' }, { status: 503 })
  }

  return new NextResponse(null, { status: 200 })
}
