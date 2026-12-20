--
-- ECHO Vault 4.0 service consumption (src/lib/vault/v4/service-envelope.ts
-- and node-delivery.ts): standing owner-set envelopes for workload
-- (daemon) identities, and owner-approved LoadCredential node deliveries.
--
-- Additive only: two new tables, nothing existing is altered or removed.
-- Idempotent: every statement is safe to re-run.
--
-- What is stored, and what never is:
--   - A service envelope is the daemon analogue of an owner envelope:
--     one workload client_id, agent actions only (the same check as
--     0015), an optional entry allow-list, and a use budget that refills
--     only when its window rolls. `uses` moves only through the store's
--     single conditional UPDATE, like vault_esh_grants.
--   - A node delivery is an owner's approval for ONE entry to be
--     delivered to ONE enrolled node workload identity for ONE named
--     service, with an expiry. The claim state is here; the credential
--     value is never stored in either table.
--   - Times are epoch milliseconds (bigint), like 0015.
--

create table if not exists vault_service_envelopes (
  client_id  text   primary key check (length(client_id) between 1 and 200),
  actions    jsonb  not null check (
    jsonb_typeof(actions) = 'array'
    and actions <@ '["metadata.read", "counts.read", "card.request", "entry.use", "audit.read"]'::jsonb
  ),
  entry_ids  jsonb  null check (entry_ids is null or jsonb_typeof(entry_ids) = 'array'),
  -- Finite budget per window; window_ms is the refill period (e.g. a day).
  max_uses   integer not null check (max_uses > 0 and max_uses <= 100000),
  window_ms  bigint  not null check (window_ms >= 60000),
  window_start bigint not null check (window_start > 0),
  uses       integer not null default 0 check (uses >= 0),
  created_by text   not null check (length(created_by) between 1 and 200),
  created_at bigint not null check (created_at > 0),
  updated_by text   not null check (length(updated_by) between 1 and 200),
  updated_at bigint not null check (updated_at > 0),
  revoked_at bigint null check (revoked_at is null or revoked_at > 0)
);

create table if not exists vault_node_deliveries (
  delivery_id   text   primary key check (length(delivery_id) between 1 and 200),
  entry_id      text   not null check (length(entry_id) between 1 and 200),
  -- The enrolled node agent's workload client_id (workload:<node>).
  node_client_id text  not null check (length(node_client_id) between 1 and 200),
  service_name  text   not null check (length(service_name) between 1 and 200),
  created_by    text   not null check (length(created_by) between 1 and 200),
  created_at    bigint not null check (created_at > 0),
  expires_at    bigint not null check (expires_at > created_at),
  claimed_at    bigint null check (claimed_at is null or claimed_at > 0),
  revoked_at    bigint null check (revoked_at is null or revoked_at > 0)
);

create index if not exists vault_node_deliveries_node_idx
  on vault_node_deliveries (node_client_id, entry_id);
