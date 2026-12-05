import 'server-only'
import { createClient, createAdmin } from '@/lib/server'
import { hasFreshCaptchaVerification } from '@/lib/auth-security'
import { integrationReadiness } from '@/lib/integration-secrets'
import { protectAccountRequest } from '@/lib/arcjet'

export type VaultResult =
  | { ok: true; accountId: string; role: 'owner'; integrations: ReturnType<typeof integrationReadiness> & {
    shopify: ReturnType<typeof integrationReadiness>['shopify'] & { connected: boolean; connectionStatus: 'not_connected' | 'connected' | 'refresh_required' | 'reauthorization_required'; shopDomain: string; scopes: string }
    billing: { plan: string; status: string }
  } }
  | { ok: false; status: 401 | 403 | 429 | 503; code: 'not_authorized_for_account' }

const denied = (status: 401 | 403 | 429 | 503): VaultResult => ({ ok: false, status, code: 'not_authorized_for_account' })

/** Return only non-secret connection metadata after verifying the active session and tenant role. */
export async function readAccountIntegrationStatus(accountId: string, request: Request): Promise<VaultResult> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(accountId)) {
    return denied(403)
  }

  const userClient = await createClient()
  const { data: { user }, error: authError } = await userClient.auth.getUser()
  if (authError || !user) return denied(401)
  if (!(await hasFreshCaptchaVerification(userClient, user.id))) return denied(403)

  const { data: membership, error: membershipError } = await userClient
    .from('org_members')
    .select('role')
    .eq('org_id', accountId)
    .eq('user_id', user.id)
    .maybeSingle()

  if (membershipError || !membership || membership.role !== 'owner') return denied(403)

  // Apply a second account-scoped budget after identity and tenant membership are verified,
  // but before the service-role lookup. Arcjet receives only a SHA-256 pseudonym of the organization UUID.
  const rate = await protectAccountRequest(request, accountId)
  if (!rate.allowed) return denied(rate.status)

  // Service-role lookup happens only after the verified store-owner check.
  const serviceClient = createAdmin()
  const [connectionResult, billingResult] = await Promise.all([
    serviceClient.from('shopify_connections')
      .select('shop_domain,granted_scopes,access_token_expires_at,refresh_token_encrypted,refresh_token_expires_at')
      .eq('org_id', accountId)
      .maybeSingle(),
    serviceClient.from('subscriptions')
      .select('plan,status')
      .eq('org_id', accountId)
      .maybeSingle(),
  ])
  if (connectionResult.error || billingResult.error) throw new Error('Could not inspect the tenant integration state')
  const connection = connectionResult.data
  const billing = billingResult.data
  const now = Date.now()
  const accessValid = !!connection && (!connection.access_token_expires_at || new Date(connection.access_token_expires_at).getTime() > now)
  const refreshValid = !!connection?.refresh_token_encrypted && (!connection.refresh_token_expires_at || new Date(connection.refresh_token_expires_at).getTime() > now)
  const connectionStatus = !connection
    ? 'not_connected'
    : accessValid
      ? 'connected'
      : refreshValid
        ? 'refresh_required'
        : 'reauthorization_required'

  const status = integrationReadiness()
  return {
    ok: true,
    accountId,
    role: 'owner',
    integrations: {
      ...status,
      shopify: {
        ...status.shopify,
        connected: accessValid || refreshValid,
        connectionStatus,
        shopDomain: connection?.shop_domain ?? '',
        scopes: connection?.granted_scopes ?? '',
      },
      billing: { plan: billing?.plan ?? 'unknown', status: billing?.status ?? 'not_configured' },
    },
  }
}
