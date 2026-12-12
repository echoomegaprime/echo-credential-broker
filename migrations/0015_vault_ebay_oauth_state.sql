-- ECHO Vault v2 — eBay OAuth consent state (src/lib/vault/v2/ebay.ts).
--
-- One row per in-flight eBay authorization. The raw `state` value handed to
-- eBay is NEVER stored: only its lowercase sha256 hex, and the CHECK below
-- rejects anything else, so a code path that tried to persist the raw value
-- fails loudly instead of leaking it into a dump. No authorization code,
-- access token, refresh token or eBay credential ever lands in this table —
-- the refresh token goes to the canonical vault via CredentialStore.put().
--
-- Single use is enforced by ONE statement in the store:
-- `update ... set consumed_at = $now where state_hash = $1
--    and consumed_at is null and expires_at > $now returning ...`
-- The row lock serializes concurrent callbacks, so a replayed or raced
-- state consumes exactly once and every later attempt matches zero rows.
-- All timestamps are epoch milliseconds (bigint) supplied by the
-- application clock, matching migrations/0002_vault_oauth.sql.
create table if not exists vault_ebay_oauth_state (
  state_hash  text primary key check (state_hash ~ '^[0-9a-f]{64}$'),
  environment text not null check (environment in ('sandbox', 'production')),
  client_id   text not null check (char_length(client_id) between 1 and 200),
  binding_hash text not null check (binding_hash ~ '^[0-9a-f]{64}$'),
  created_at  bigint not null check (created_at >= 0),
  expires_at  bigint not null check (expires_at > created_at and expires_at - created_at <= 600000),
  consumed_at bigint check (consumed_at >= created_at and consumed_at < expires_at)
);

create index if not exists vault_ebay_oauth_state_expires_idx
  on vault_ebay_oauth_state (expires_at);

-- One shared fixed-window counter across broker workers. No caller identifiers.
create table if not exists vault_ebay_callback_window (
  singleton boolean primary key check (singleton),
  bucket bigint not null,
  attempts integer not null check (attempts between 1 and 60)
);
