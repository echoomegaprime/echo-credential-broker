--
-- ECHO Vault in-chat entry card capabilities (src/lib/vault/v2/chat-card.ts,
-- docs/IN-CHAT-CARD.md).
--
-- One row per card that was opened in a chat widget. What is stored, and what
-- never is:
--   - client_id  the OAuth client that requested the card (the only one that may
--                open it); redeem voids a capability whose card no longer
--                belongs to this client.
--   - cap_hash   sha256 hex of the single-use capability the widget presents to
--                POST /api/card/redeem. The capability itself exists in one tool
--                result `_meta` and in the widget's memory; never in a row.
--   - challenge  base64url(sha256(verifier)) the widget chose when it opened the
--                card. The verifier (a random value that never leaves the
--                widget except in the redeem request) is not stored.
--   - No vault secret, no verifier, no card URL token.
--
-- Re-opening a card replaces its row (the older widget's capability dies).
-- Idempotent: every statement is safe to re-run.

create table if not exists vault_card_caps (
  card_id    text primary key references vault_cards (id) on delete cascade check (card_id ~ '^vc_[0-9a-f]{32}$'),
  client_id  text not null,
  cap_hash   text not null check (cap_hash ~ '^[0-9a-f]{64}$'),
  challenge  text not null check (challenge ~ '^[A-Za-z0-9_-]{43}$'),
  opened_at  timestamptz not null,
  expires_at timestamptz not null,
  attempts   integer not null default 0 check (attempts >= 0),
  spent      boolean not null default false
);
