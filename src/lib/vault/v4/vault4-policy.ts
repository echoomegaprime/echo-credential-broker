/**
 * ECHO Vault 4.0 policy core.
 *
 * Pure decisions only: no I/O, no crypto, no plaintext, no secret values.
 * The broker keeps its existing entry store, cards, multiple accounts per
 * site, audit chain, OAuth server and encryption. vault4-store.ts in this
 * directory persists seat identities, owner envelopes and capped grants and
 * enforces these decisions around an atomic grant spend; this module is
 * not live enforcement by itself — that requires the gateway / OAuth /
 * owner-console call sites to call it, with real injected verifiers.
 *
 * Non-negotiables encoded here:
 * - Owner fresh auth for policy/scope/client admin, envelope create/widen,
 *   rotation, revocation, deletion, node-delivery approval.
 * - No agent scope-admin or self-widening at any ESH tier/trust/seat. The
 *   single owner-ordered exception is ENROLLMENT_ACTION below: it can only
 *   ever mint capped workload service envelopes (never a seat envelope,
 *   never the spending seat's own ceiling), so it is delegation inside a
 *   fixed code ceiling, not scope-admin.
 * - ESH grants spend only inside an owner-set envelope; verified by an
 *   injected ESH verifier, capped, session/identity/entry bound, <=7 days.
 * - A card requester never fills their own card; owner fills cards.
 * - "Never expire unless revoked" covers the owner-approved client
 *   registration / offline_access connection family only. It does NOT
 *   make access tokens, ESH grants, one-time cards/codes, or per-task
 *   capped authorizations immortal.
 */

export const OWNER_ONLY = new Set([
  "policy.admin", "scope.admin", "client.admin",
  "credential.rotate", "credential.revoke", "entry.delete",
  "envelope.create", "envelope.widen", "node_delivery.approve",
]);
export const AGENT_ACTIONS = new Set([
  "metadata.read", "counts.read", "card.request", "entry.use", "audit.read",
  "service.enrollment",
]);

/**
 * The agent-delegated enrollment action (owner's standing delegation,
 * 2026-12-21): an ESH grant carrying ONLY this action may spend — through
 * authorizeAgent, inside an owner (or bootstrap) envelope — on the two
 * agent enrollment tools in gateway.ts, which create/revoke workload
 * SERVICE envelopes inside code-enforced caps (service-envelope.ts:
 * entry.use only, max 25 uses, window <= 24 h, agent-marked, owner
 * revocable). It authorizes no consumption: no consumption tool maps to
 * it, and the service-envelope shape check refuses it, so it can never
 * become a workload's spend action or widen any seat's own envelope.
 */
export const ENROLLMENT_ACTION = "service.enrollment";
export const TIER_CAPS: Record<string, number> = {
  T0: 50, T1: 25, T2: 10, T3: 5, irreversible: 3,
};
const TIER_ORDER = ["T0", "T1", "T2", "T3", "irreversible"];
export const MAX_GRANT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const OWNER_AUTH_MAX_AGE_MS = 5 * 60 * 1000;
/** Short-lived access tokens; silent refresh, not long access tokens. */
export const MAX_ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000;

export class Denied extends Error {}

export interface OwnerAssertion {
  subject: string; method: string; authenticatedAtMs: number; assertionId: string;
}
export interface SeatIdentity {
  seatId: string; oauthClientId: string; vouched: boolean;
  revokedAtMs?: number | null;
}
export interface Envelope {
  seatId: string; oauthClientId: string; actions: string[];
  maxTier: string; entryIds?: string[] | null; // null/undefined = owner chose all
}
export interface EshGrant {
  grantId: string; seatId: string; oauthClientId: string; sessionId: string;
  actions: string[]; tier: string; issuedAtMs: number; expiresAtMs: number;
  maxUses: number; uses: number; entryIds?: string[] | null;
  revokedAtMs?: number | null; signature: string;
}

export function requireFreshOwner(
  a: OwnerAssertion | null | undefined, nowMs: number,
  verifyOwner: (a: OwnerAssertion) => boolean,
): void {
  if (!a) throw new Denied("owner authentication required");
  if (!Number.isFinite(nowMs) || !Number.isFinite(a.authenticatedAtMs))
    throw new Denied("owner authentication is not fresh");
  const age = nowMs - a.authenticatedAtMs;
  if (age < 0 || age > OWNER_AUTH_MAX_AGE_MS)
    throw new Denied("owner authentication is not fresh");
  if (!verifyOwner(a)) throw new Denied("owner assertion did not verify");
}

export function authorizeOwnerAdmin(
  action: string, a: OwnerAssertion | null | undefined, nowMs: number,
  verifyOwner: (a: OwnerAssertion) => boolean,
): void {
  if (!OWNER_ONLY.has(action)) throw new Denied("not an owner-admin action");
  requireFreshOwner(a, nowMs, verifyOwner);
}

export function validateEnvelope(e: Envelope): Envelope {
  const bad = e.actions.filter((x) => !AGENT_ACTIONS.has(x));
  if (bad.length) throw new Denied(`envelope may contain only agent actions: ${bad.join(",")}`);
  if (new Set(e.actions).size !== e.actions.length)
    throw new Denied("envelope actions must not repeat");
  if (!Object.hasOwn(TIER_CAPS, e.maxTier)) throw new Denied("unknown tier");
  return e;
}

/**
 * Decision only. The caller MUST then spend atomically in the real store,
 * e.g. one conditional update that increments uses only where
 * uses < max_uses AND revoked_at IS NULL AND expires_at > now, and must
 * fail closed if zero rows changed. Checking here then writing later
 * without that condition would be a race, not a cap.
 */
export function authorizeAgent(args: {
  seat: SeatIdentity; envelope: Envelope; grant: EshGrant; action: string;
  /** The minimum ESH tier the call itself requires (the gateway mapping's
   * tier for the tool being authorized). A grant below it never authorizes
   * the call, however generous its use cap. */
  requiredTier: string;
  sessionId: string; nowMs: number; entryId?: string | null;
  verifyEshGrant: (g: EshGrant) => boolean;
}): { grantId: string; spend: 1 } {
  const { seat, envelope, grant, action, nowMs } = args;
  validateEnvelope(envelope);
  if (OWNER_ONLY.has(action) || !AGENT_ACTIONS.has(action))
    throw new Denied("action is not agent-authorizable");
  if (!seat.vouched) throw new Denied("seat is not vouched");
  if (seat.revokedAtMs != null) throw new Denied("seat identity revoked");
  if (envelope.seatId !== seat.seatId || envelope.oauthClientId !== seat.oauthClientId)
    throw new Denied("envelope identity mismatch");
  if (grant.seatId !== seat.seatId || grant.oauthClientId !== seat.oauthClientId)
    throw new Denied("grant identity mismatch");
  if (grant.sessionId !== args.sessionId) throw new Denied("grant session mismatch");
  if (grant.revokedAtMs != null) throw new Denied("grant revoked");
  if (!envelope.actions.includes(action) || !grant.actions.includes(action))
    throw new Denied("action outside owner envelope or grant");
  if (!Object.hasOwn(TIER_CAPS, grant.tier) ||
      TIER_ORDER.indexOf(grant.tier) > TIER_ORDER.indexOf(envelope.maxTier))
    throw new Denied("tier outside owner envelope");
  // The call's own minimum tier binds independently of the envelope: the
  // envelope says what the seat may ever do, the mapping says what THIS
  // tool demands (inject/transfer T3, entry-use writes T2, …). Without
  // this check a T0 grant (cap 50) containing entry.use would authorize
  // a T3 tool at a 50-use cap and skip its per-request approval.
  if (!Object.hasOwn(TIER_CAPS, args.requiredTier) ||
      TIER_ORDER.indexOf(grant.tier) < TIER_ORDER.indexOf(args.requiredTier))
    throw new Denied("grant tier below the tier this call requires");
  if (grant.expiresAtMs <= grant.issuedAtMs ||
      grant.expiresAtMs - grant.issuedAtMs > MAX_GRANT_TTL_MS)
    throw new Denied("grant TTL invalid or over 7 days");
  if (nowMs < grant.issuedAtMs || nowMs >= grant.expiresAtMs)
    throw new Denied("grant not currently valid");
  if (!Number.isInteger(grant.maxUses) || !Number.isInteger(grant.uses) ||
      grant.uses < 0 || !(grant.maxUses > 0 && grant.maxUses <= TIER_CAPS[grant.tier]))
    throw new Denied("grant use cap invalid for tier");
  if (grant.uses >= grant.maxUses) throw new Denied("grant exhausted");
  for (const allowed of [envelope.entryIds, grant.entryIds]) {
    if (allowed != null && !(args.entryId && allowed.includes(args.entryId)))
      throw new Denied("entry outside envelope or grant");
  }
  if (!args.verifyEshGrant(grant))
    throw new Denied("ESH grant signature did not verify");
  return { grantId: grant.grantId, spend: 1 };
}

/** Truthful, separately labelled counts. Cache is never the total; never sum stores. */
export function labelledCounts(args: {
  entries: { site: string; status: string; deleted?: boolean }[] | null;
  providerCacheCount: number;
  canonicalMetadataCount?: number | null;
}): Record<string, unknown> {
  const canonical = args.canonicalMetadataCount ?? null;
  if (args.entries === null) {
    // Denied or store failure: nulls, not fabricated zeroes (PR #34 behaviour).
    return {
      entry_store_total: null, entry_store_active: null,
      entry_store_needs_reentry: null, entry_store_unclassified: null,
      distinct_sites: null, provider_cache_count: args.providerCacheCount,
      credential_count: args.providerCacheCount, credential_count_source: "provider_cache",
      canonical_metadata_count: canonical,
      canonical_metadata_count_known: canonical !== null,
    };
  }
  const es = args.entries.filter((e) => !e.deleted);
  const active = es.filter((e) => e.status === "active").length;
  const reentry = es.filter((e) => e.status === "needs_reentry").length;
  return {
    entry_store_total: es.length,
    entry_store_active: active,
    entry_store_needs_reentry: reentry,
    entry_store_unclassified: es.length - active - reentry,
    distinct_sites: new Set(es.map((e) => e.site)).size,
    provider_cache_count: args.providerCacheCount,
    credential_count: args.providerCacheCount, // legacy field, explicitly labelled
    credential_count_source: "provider_cache",
    canonical_metadata_count: canonical,
    canonical_metadata_count_known: canonical !== null,
  };
}

/* ---- offline_access: never expire unless revoked, immediate revocation ---- */

export interface ConnectionFamily {
  clientId: string;
  ownerRegistered: boolean;
  /** Scopes the OWNER approved at consent; must include offline_access. */
  ownerApprovedScopes: string[];
  clientRevokedAtMs?: number | null;
  consentRevokedAtMs?: number | null;
  familyRevokedAtMs?: number | null;
  // Deliberately NO absolute/idle family expiry field.
}
export interface RefreshTokenState {
  usedAtMs?: number | null; revokedAtMs?: number | null;
}

export function mayIssueOfflineAccess(f: ConnectionFamily, requestedScopes: string[]): boolean {
  return f.ownerRegistered
    && f.clientRevokedAtMs == null && f.consentRevokedAtMs == null
    && f.familyRevokedAtMs == null
    && requestedScopes.includes("offline_access")
    && f.ownerApprovedScopes.includes("offline_access")
    // Scope intersection: refresh can never widen beyond owner consent.
    && requestedScopes.every((s) => f.ownerApprovedScopes.includes(s));
}

export type RefreshDecision =
  | { decision: "rotate"; accessTokenTtlMs: number }
  | { decision: "deny"; reason: string }
  | { decision: "reuse_revoke_family"; reason: string };

/**
 * No time-based family expiry is consulted — an owner-approved connection
 * stays live until revoked. Revocation is checked on every refresh (and
 * the gateway must check it on every access-token use, or a revoked
 * connection lives on until the short access token lapses).
 * Refresh tokens are single-use and rotated; replay of a used token
 * revokes the family. NOTE: PR #30 proposes a 30s concurrent-refresh
 * grace that loosens exactly this check — that is an owner/reviewer
 * security decision, not silently adopted here.
 */
export function refreshDecision(
  f: ConnectionFamily, t: RefreshTokenState, accessTokenTtlMs = MAX_ACCESS_TOKEN_TTL_MS,
): RefreshDecision {
  if (!f.ownerRegistered || !f.ownerApprovedScopes.includes("offline_access"))
    return { decision: "deny", reason: "offline_access not owner-approved" };
  if (f.clientRevokedAtMs != null) return { decision: "deny", reason: "client revoked" };
  if (f.consentRevokedAtMs != null) return { decision: "deny", reason: "consent revoked" };
  if (f.familyRevokedAtMs != null) return { decision: "deny", reason: "family revoked" };
  if (t.revokedAtMs != null) return { decision: "deny", reason: "refresh token revoked" };
  if (t.usedAtMs != null)
    return { decision: "reuse_revoke_family", reason: "refresh token reuse" };
  if (!(accessTokenTtlMs > 0 && accessTokenTtlMs <= MAX_ACCESS_TOKEN_TTL_MS))
    return { decision: "deny", reason: "access token TTL out of bounds" };
  return { decision: "rotate", accessTokenTtlMs };
}

/**
 * The envelope as a ceiling, without a grant: the checks the gateway runs
 * for a seat-bound client even when no ESH grant is presented, so a seat
 * can never spend outside what the owner set — a Telegram approval cannot
 * widen an envelope either; only the owner editing the envelope can.
 * (authorizeAgent re-checks all of this, plus the grant, on a spend.)
 */
export function checkEnvelopeCeiling(args: {
  envelope: Envelope; action: string; tier: string;
  entryId?: string | null; extraEntryIds?: string[];
}): void {
  validateEnvelope(args.envelope);
  if (OWNER_ONLY.has(args.action) || !AGENT_ACTIONS.has(args.action))
    throw new Denied("action is not agent-authorizable");
  if (!args.envelope.actions.includes(args.action))
    throw new Denied("action outside owner envelope");
  if (!Object.hasOwn(TIER_CAPS, args.tier) ||
      TIER_ORDER.indexOf(args.tier) > TIER_ORDER.indexOf(args.envelope.maxTier))
    throw new Denied("tier outside owner envelope");
  if (args.envelope.entryIds != null) {
    for (const id of [args.entryId ?? null, ...(args.extraEntryIds ?? [])]) {
      if (!id || !args.envelope.entryIds.includes(id))
        throw new Denied("entry outside envelope");
    }
  }
}

/** Card requester never fills their own card; filling is fresh-owner only. */
export function authorizeCardFill(args: {
  requesterSeatId: string; owner: OwnerAssertion | null | undefined;
  nowMs: number; verifyOwner: (a: OwnerAssertion) => boolean;
}): void {
  requireFreshOwner(args.owner, args.nowMs, args.verifyOwner);
  if (args.owner!.subject === args.requesterSeatId)
    throw new Denied("card requester may not fill their own card");
}
