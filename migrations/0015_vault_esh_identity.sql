--
-- ECHO Vault 4.0 ESH seat identities, owner envelopes and capped ESH grants
-- (src/lib/vault/v4/vault4-store.ts, policy in src/lib/vault/v4/vault4-policy.ts).
--
-- Additive only: three new tables, nothing existing is altered or removed.
-- Idempotent: every statement is safe to re-run. The runner
-- (scripts/migrate.mjs / src/lib/db.ts) applies top-level migrations/*.sql
-- once each, in name order, inside one transaction.
--
-- What is stored, and what never is:
--   - Seat <-> OAuth client binding. oauth_client_id is UNIQUE: one OAuth
--     client per seat, so a shared client id can never share a seat's grant.
--   - The owner-set envelope ceiling per seat. A check constraint keeps its
--     actions inside the agent action set, so no row — however written — can
--     carry policy/scope/client admin for an agent.
--   - Capped ESH grants as presented and verified by the injected ESH
--     verifier: identity/session binding, agent actions only, tier, a
--     <= 7 day window, a finite per-tier use cap and the spent count.
--     `uses` only moves through the store's single conditional UPDATE.
--   - No vault secret, no credential value, no private key.
--
-- Times are epoch milliseconds (bigint) from the application clock, like
-- vault_console_* (0011) and vault_rate_limits (0010), so tests can inject
-- a clock and the memory and SQL stores agree. 604800000 ms = 7 days.
-- The envelope deliberately has no oauth_client_id column: the seat row is
-- the one binding, joined on read, so the two can never drift apart.

create table if not exists vault_seat_identities (
  seat_id         text    primary key check (length(seat_id) between 1 and 200),
  oauth_client_id text    not null unique check (length(oauth_client_id) between 1 and 200),
  vouched         boolean not null default false,
  created_by      text    not null check (length(created_by) between 1 and 200),
  created_at      bigint  not null check (created_at > 0),
  revoked_at      bigint  null check (revoked_at is null or revoked_at > 0)
);

create table if not exists vault_owner_envelopes (
  seat_id    text   primary key references vault_seat_identities (seat_id),
  -- Agent actions only (AGENT_ACTIONS in vault4-policy.ts). Containment on a
  -- jsonb array also refuses non-string and admin elements; empty = the
  -- owner disabled the seat, which is a valid ceiling.
  actions    jsonb  not null check (
    jsonb_typeof(actions) = 'array'
    and actions <@ '["metadata.read", "counts.read", "card.request", "entry.use", "audit.read"]'::jsonb
  ),
  max_tier   text   not null check (max_tier in ('T0', 'T1', 'T2', 'T3', 'irreversible')),
  -- null = the owner chose every entry; an array is an explicit allow-list.
  entry_ids  jsonb  null check (entry_ids is null or jsonb_typeof(entry_ids) = 'array'),
  updated_by text   not null check (length(updated_by) between 1 and 200),
  updated_at bigint not null check (updated_at > 0)
);

create table if not exists vault_esh_grants (
  grant_id        text    primary key check (length(grant_id) between 1 and 200),
  seat_id         text    not null references vault_seat_identities (seat_id),
  oauth_client_id text    not null check (length(oauth_client_id) between 1 and 200),
  session_id      text    not null check (length(session_id) between 1 and 200),
  actions         jsonb   not null check (
    jsonb_typeof(actions) = 'array'
    and jsonb_array_length(actions) > 0
    and actions <@ '["metadata.read", "counts.read", "card.request", "entry.use", "audit.read"]'::jsonb
  ),
  tier            text    not null check (tier in ('T0', 'T1', 'T2', 'T3', 'irreversible')),
  issued_at       bigint  not null check (issued_at > 0),
  expires_at      bigint  not null,
  max_uses        integer not null,
  uses            integer not null default 0,
  entry_ids       jsonb   null check (entry_ids is null or jsonb_typeof(entry_ids) = 'array'),
  -- The ESH signature over the grant as presented, re-verified by the
  -- injected verifier on registration and on every spend. Never a key.
  signature       text    not null check (length(signature) between 1 and 8192),
  revoked_at      bigint  null check (revoked_at is null or revoked_at > 0),
  check (expires_at > issued_at and expires_at <= issued_at + 604800000),
  -- Finite, and never above the tier cap (TIER_CAPS in vault4-policy.ts).
  check (max_uses > 0 and max_uses <= case tier
    when 'T0' then 50 when 'T1' then 25 when 'T2' then 10
    when 'T3' then 5 else 3 end),
  check (uses >= 0 and uses <= max_uses)
);

create index if not exists vault_esh_grants_seat_idx
  on vault_esh_grants (seat_id, session_id);
