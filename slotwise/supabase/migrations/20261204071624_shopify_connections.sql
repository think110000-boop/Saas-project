create table shopify_connections (
  org_id uuid primary key references organizations(id) on delete cascade,
  shop_domain text not null unique check (shop_domain ~ '^[a-z0-9][a-z0-9-]*\.myshopify\.com$'),
  access_token_encrypted text not null,
  refresh_token_encrypted text not null,
  access_token_expires_at timestamptz not null,
  refresh_token_expires_at timestamptz not null,
  granted_scopes text not null default '',
  connected_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table shopify_connections enable row level security;
revoke all on shopify_connections from anon, authenticated;
grant all on shopify_connections to service_role;
create index shopify_connections_shop_domain_idx on shopify_connections(shop_domain);