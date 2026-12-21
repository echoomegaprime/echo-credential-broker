--
-- ECHO Vault 4.0: seat envelopes may carry the enrollment action.
--
-- Migration 0015 predates agent-delegated enrollment (PR #41): its
-- actions CHECK on vault_owner_envelopes allows only the five
-- consumption actions. PR #41 made "service.enrollment" a legitimate
-- member of AGENT_ACTIONS (src/lib/vault/v4/vault4-policy.ts), and the
-- grant bootstrap path inserts a seat envelope spanning every agent
-- action - which the 0015 CHECK refuses on the SQL backend, so no
-- first grant for a new seat could ever register there (found live
-- 2026-12-21 during the trust-root canary; the enrollment path had
-- only been exercised against the memory backend, which carries no
-- such constraint). This widens the CHECK to the full agent-action
-- set on BOTH 0015 tables that carry it - the seat envelope and the
-- grant itself. Owner-only and admin actions remain refused, and
-- service envelopes (0016) keep the narrower set: a workload's spend
-- actions never include enrollment.
--
-- Idempotent under the _migrations ledger: applied exactly once.
--

alter table vault_owner_envelopes
  drop constraint if exists vault_owner_envelopes_actions_check;

alter table vault_owner_envelopes
  add constraint vault_owner_envelopes_actions_check check (
    jsonb_typeof(actions) = 'array'
    and actions <@ '["metadata.read", "counts.read", "card.request", "entry.use", "audit.read", "service.enrollment"]'::jsonb
  );

alter table vault_esh_grants
  drop constraint if exists vault_esh_grants_actions_check;

alter table vault_esh_grants
  add constraint vault_esh_grants_actions_check check (
    jsonb_typeof(actions) = 'array'
    and actions <@ '["metadata.read", "counts.read", "card.request", "entry.use", "audit.read", "service.enrollment"]'::jsonb
  );
