import { test } from "node:test";
import assert from "node:assert/strict";
import {
  Denied, authorizeAgent, authorizeCardFill, authorizeOwnerAdmin,
  labelledCounts, mayIssueOfflineAccess, refreshDecision, validateEnvelope,
} from "./vault4-policy.ts";

const NOW = 1_800_000_000_000;
const seat = { seatId: "seat-a", oauthClientId: "client-a", vouched: true };
const envelope = { seatId: "seat-a", oauthClientId: "client-a",
  actions: ["metadata.read", "counts.read", "card.request", "entry.use"],
  maxTier: "T2", entryIds: null };
const grant = (o: object = {}) => ({ grantId: "g1", seatId: "seat-a",
  oauthClientId: "client-a", sessionId: "s1", actions: ["entry.use"],
  tier: "T2", issuedAtMs: NOW - 1000, expiresAtMs: NOW + 60_000,
  maxUses: 10, uses: 0, entryIds: ["ent_1"], signature: "synthetic", ...o });
const call = (o: object = {}) => authorizeAgent({ seat, envelope, grant: grant(),
  action: "entry.use", requiredTier: "T1", sessionId: "s1", nowMs: NOW, entryId: "ent_1",
  verifyEshGrant: () => true, ...o } as never);
const owner = (o: object = {}) => ({ subject: "owner", method: "webauthn",
  authenticatedAtMs: NOW - 1000, assertionId: "a1", ...o });

test("valid capped verified grant inside envelope spends once", () => {
  assert.deepEqual(call(), { grantId: "g1", spend: 1 });
});
test("no ESH tier gives scope admin / self-widening", () => {
  for (const a of ["scope.admin", "policy.admin", "client.admin",
                   "envelope.widen", "credential.revoke", "entry.delete"])
    assert.throws(() => call({ action: a }), Denied);
  assert.throws(() => validateEnvelope({ ...envelope, actions: ["scope.admin"] }), Denied);
});
test("identity, session, vouched, signature, entry, tier limits", () => {
  assert.throws(() => call({ seat: { ...seat, vouched: false } }), Denied);
  assert.throws(() => call({ grant: grant({ oauthClientId: "other" }) }), Denied);
  assert.throws(() => call({ sessionId: "other" }), Denied);
  assert.throws(() => call({ verifyEshGrant: () => false }), Denied);
  assert.throws(() => call({ entryId: "ent_2" }), Denied);
  assert.throws(() => call({ grant: grant({ tier: "T3", maxUses: 5 }) }), Denied);
});
test("grant tier must meet the tier the call itself requires", () => {
  // Isolate the required-tier check from the envelope ceiling: an
  // envelope whose maxTier is T3, so only the call's minimum can bind.
  const wide = { ...envelope, maxTier: "T3" };
  // A T0 grant (cap 50) never authorizes a T3 call.
  assert.throws(() => call({ envelope: wide, requiredTier: "T3",
    grant: grant({ tier: "T0", maxUses: 50 }) }), Denied);
  // A T2 grant is below a T3 call, at a T2 call, above a T1 call.
  assert.throws(() => call({ envelope: wide, requiredTier: "T3" }), Denied);
  assert.deepEqual(call({ envelope: wide, requiredTier: "T2" }), { grantId: "g1", spend: 1 });
  assert.deepEqual(call({ envelope: wide, requiredTier: "T1" }), { grantId: "g1", spend: 1 });
  // A T3 grant at a T3 call spends.
  assert.deepEqual(call({ envelope: wide, requiredTier: "T3",
    grant: grant({ tier: "T3", maxUses: 5 }) }), { grantId: "g1", spend: 1 });
  // An unknown required tier fails closed, never open.
  assert.throws(() => call({ envelope: wide, requiredTier: "T9" }), Denied);
});
test("TTL <=7d, cap per tier, exhaustion, revocation", () => {
  assert.throws(() => call({ grant: grant({ expiresAtMs: NOW + 8 * 864e5 }) }), Denied);
  assert.throws(() => call({ grant: grant({ maxUses: 11 }) }), Denied);
  assert.throws(() => call({ grant: grant({ uses: 10 }) }), Denied);
  assert.throws(() => call({ grant: grant({ revokedAtMs: NOW }) }), Denied);
});
test("owner admin needs fresh verified owner", () => {
  authorizeOwnerAdmin("scope.admin", owner(), NOW, () => true);
  assert.throws(() => authorizeOwnerAdmin("scope.admin", null, NOW, () => true), Denied);
  assert.throws(() => authorizeOwnerAdmin("scope.admin",
    owner({ authenticatedAtMs: NOW - 6 * 60_000 }), NOW, () => true), Denied);
  assert.throws(() => authorizeOwnerAdmin("scope.admin", owner(), NOW, () => false), Denied);
});
test("counts: 302-style entries vs 5 provider cache kept apart, null canonical", () => {
  const c = labelledCounts({ providerCacheCount: 5, entries: [
    { site: "a.example", status: "active" }, { site: "a.example", status: "active" },
    { site: "b.example", status: "needs_reentry" },
    { site: "c.example", status: "active", deleted: true },
    { site: "d.example", status: "flagged" }] });
  assert.equal(c.entry_store_total, 4); assert.equal(c.entry_store_active, 2);
  assert.equal(c.entry_store_needs_reentry, 1); assert.equal(c.entry_store_unclassified, 1);
  assert.equal(c.distinct_sites, 3); assert.equal(c.provider_cache_count, 5);
  assert.equal(c.credential_count_source, "provider_cache");
  assert.equal(c.canonical_metadata_count, null);
  assert.equal(c.canonical_metadata_count_known, false);
  const denied = labelledCounts({ providerCacheCount: 5, entries: null });
  assert.equal(denied.entry_store_total, null); // never a fabricated zero
});
const fam = (o: object = {}) => ({ clientId: "client-a", ownerRegistered: true,
  ownerApprovedScopes: ["vault.read", "offline_access"], ...o });
test("offline_access only owner-registered, owner-approved, no widening", () => {
  assert.equal(mayIssueOfflineAccess(fam(), ["vault.read", "offline_access"]), true);
  assert.equal(mayIssueOfflineAccess(fam(), ["vault.admin", "offline_access"]), false);
  assert.equal(mayIssueOfflineAccess(fam({ ownerRegistered: false }),
    ["offline_access"]), false);
  assert.equal(mayIssueOfflineAccess(
    fam({ ownerApprovedScopes: ["vault.read"] }), ["offline_access"]), false);
});
test("refresh: no family expiry, immediate revocation, reuse revokes family", () => {
  // No issued/idle/absolute expiry input exists to expire the family.
  assert.equal(refreshDecision(fam(), {}).decision, "rotate");
  for (const k of ["clientRevokedAtMs", "consentRevokedAtMs", "familyRevokedAtMs"])
    assert.equal(refreshDecision(fam({ [k]: NOW }), {}).decision, "deny");
  assert.equal(refreshDecision(fam(), { revokedAtMs: NOW }).decision, "deny");
  assert.equal(refreshDecision(fam(), { usedAtMs: NOW }).decision, "reuse_revoke_family");
  assert.equal(refreshDecision(fam(), {}, 24 * 3600_000).decision, "deny");
});
test("card requester never fills own card; fresh owner only", () => {
  authorizeCardFill({ requesterSeatId: "seat-a", owner: owner(), nowMs: NOW,
    verifyOwner: () => true });
  assert.throws(() => authorizeCardFill({ requesterSeatId: "seat-a",
    owner: owner({ subject: "seat-a" }), nowMs: NOW, verifyOwner: () => true }), Denied);
  assert.throws(() => authorizeCardFill({ requesterSeatId: "seat-a",
    owner: null, nowMs: NOW, verifyOwner: () => true }), Denied);
});
