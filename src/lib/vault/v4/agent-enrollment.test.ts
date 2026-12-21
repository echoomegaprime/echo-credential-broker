/**
 * Vault 4.0 agent-delegated service enrollment tests.
 *
 * The path under test: an ESH grant whose only action is
 * service.enrollment (a) bootstraps its own seat on registration — the
 * trusted signature is the vouch — and (b) once spent through the gate,
 * authorizes the service_envelope_set_agent / _revoke_agent tools, whose
 * writes are capped in code (entry.use only, <= 25 uses, <= 24 h window,
 * created_by "agent") and can never touch an owner-managed envelope.
 *
 * Everything is in-memory or faked, like esh-gateway.test.ts. Synthetic
 * identities, grants and secrets only.
 */
import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { FakeVaultBackend } from "../backend.ts";
import { CredentialStore } from "../store.ts";
import { MemoryApprovalStore } from "../v2/approvals.ts";
import {
  MemoryCardStore,
  MemoryEntryStore,
  listEntries,
  requestCard,
  submitCard,
  type CardsDeps,
} from "../v2/cards.ts";
import type { ClientIdentity } from "../v2/contracts.ts";
import { MemoryEntryGrantStore } from "../v2/entry-grants.ts";
import { dispatchTool, type GatewayDeps, type GatewayResult } from "../v2/gateway.ts";
import { Ledger, MemoryLedgerStore } from "../v2/ledger.ts";
import { MemoryRateLimitStore, setDefaultRateLimitStore } from "../v2/rate-limit-store.ts";
import { type EshGrant, type OwnerAssertion } from "./vault4-policy.ts";
import { MemoryVault4Store, type Vault4Store } from "./vault4-store.ts";
import { MemoryServiceEnvelopeStore } from "./service-envelope.ts";
import { MemoryNodeDeliveryStore } from "./node-delivery.ts";
import { resetOwnerAssertionsForTests } from "./owner-assertions.ts";
import type { Vault4GatewayDeps } from "./esh-gateway.ts";

setDefaultRateLimitStore(new MemoryRateLimitStore());

const NOW = Date.UTC(2026, 11, 21, 6, 0, 0);
const SECRET = "synthetic-entry-secret-0123456789";
const ENV: NodeJS.ProcessEnv = {
  TELEGRAM_BOT_TOKEN: "123456789:AAH_TESTONLY_bot_token_do_not_use_0123456789",
  ECHO_VAULT_APPROVER_TELEGRAM_ID: "424242",
  ECHO_VAULT_PUBLIC_URL: "https://vault.example.test",
  ECHO_VAULT_APPROVAL_HMAC_KEY: "test-only-approval-hmac-key-0123456789abcdef",
  ECHO_VAULT_TELEGRAM_WEBHOOK_SECRET: "test-only-webhook-secret",
};

const LYRA_CLIENT = "oc_lyra_test";
const lyraIdentity: ClientIdentity = {
  client_id: LYRA_CLIENT,
  name: "Lyra test seat",
  kind: "oauth",
  scopes: ["vault.read", "vault.write", "audit.read"],
};
const plainIdentity: ClientIdentity = {
  client_id: "oc_plain",
  name: "Plain",
  kind: "oauth",
  scopes: ["vault.read", "vault.write", "audit.read"],
};
const echoWorkload: ClientIdentity = {
  client_id: "workload:echo",
  name: "Echo workload",
  kind: "workload",
  scopes: ["vault.read", "vault.write"],
};

const ownerAssertion = (o: Partial<OwnerAssertion> = {}): OwnerAssertion => ({
  subject: "owner:0123456789ab",
  method: "webauthn",
  authenticatedAtMs: NOW - 1_000,
  assertionId: "synthetic-owner-assertion",
  ...o,
});
const verifyOwner = (a: OwnerAssertion) => a.assertionId === "synthetic-owner-assertion";
const verifyEshGrant = (g: EshGrant) => g.signature === `synthetic-sig-${g.grantId}`;

/** The delegation grant: service.enrollment ONLY, T3 (cap 5 uses). */
const enrollmentGrant = (o: Partial<EshGrant> = {}): EshGrant => {
  const g: EshGrant = {
    grantId: "grant-enroll-1",
    seatId: "seat-lyra",
    oauthClientId: LYRA_CLIENT,
    sessionId: "session-lyra",
    actions: ["service.enrollment"],
    tier: "T3",
    issuedAtMs: NOW - 60_000,
    expiresAtMs: NOW + 3_600_000,
    maxUses: 5,
    uses: 0,
    entryIds: null,
    signature: "",
    ...o,
  };
  if (!o.signature) g.signature = `synthetic-sig-${g.grantId}`;
  return g;
};

function presentArgs(g: EshGrant): Record<string, unknown> {
  return {
    grant_id: g.grantId,
    seat_id: g.seatId,
    oauth_client_id: g.oauthClientId,
    session_id: g.sessionId,
    actions: g.actions,
    tier: g.tier,
    issued_at: g.issuedAtMs,
    expires_at: g.expiresAtMs,
    max_uses: g.maxUses,
    ...(g.entryIds ? { entry_ids: g.entryIds } : {}),
    signature: g.signature,
  };
}

const grantArgs = { esh_grant_id: "grant-enroll-1", esh_session_id: "session-lyra" };
const targetEnvelope = {
  client_id: "workload:echo",
  actions: ["entry.use"],
  max_uses: 25,
  window_ms: 86_400_000,
};

interface World {
  deps: GatewayDeps;
  v4: Vault4Store;
  services: MemoryServiceEnvelopeStore;
  ledger: Ledger;
  ledgerStore: MemoryLedgerStore;
  siteCalls: Array<{ url: string; auth: string }>;
  call: (who: ClientIdentity, name: string, args?: Record<string, unknown>) => Promise<GatewayResult>;
}

async function makeWorld(): Promise<World> {
  const telegram: Array<{ payload: Record<string, unknown> }> = [];
  const telegramFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    telegram.push({ payload: JSON.parse(String(init?.body ?? "{}")) });
    return new Response(JSON.stringify({ ok: true, result: { message_id: telegram.length } }), { status: 200 });
  }) as typeof fetch;

  const siteCalls: World["siteCalls"] = [];
  const siteFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    siteCalls.push({ url: String(input), auth });
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;

  const backend = new FakeVaultBackend();
  const ledgerStore = new MemoryLedgerStore();
  const ledger = new Ledger({ store: ledgerStore });
  const cards: CardsDeps = {
    entries: new MemoryEntryStore(),
    cards: new MemoryCardStore(),
    backend,
    ledger: (input) => ledger.append(input),
    fetch: telegramFetch,
    env: ENV,
    now: () => NOW,
  };
  const v4 = new MemoryVault4Store({ verifyOwner, verifyEshGrant });
  const services = new MemoryServiceEnvelopeStore(verifyOwner);
  const vault4: Vault4GatewayDeps = {
    store: v4,
    services,
    deliveries: new MemoryNodeDeliveryStore(verifyOwner),
    ownerAssertionFor: () => null,
  };
  const deps: GatewayDeps = {
    ledger: (input) => ledger.append(input),
    listLedger: (opts) => ledger.list(opts),
    verifyLedger: () => ledger.verify(),
    ledgerHead: () => ledger.head(),
    approvals: { store: new MemoryApprovalStore(), fetch: telegramFetch, env: ENV, now: () => NOW },
    rules: [],
    store: new CredentialStore(backend),
    cards,
    grants: new MemoryEntryGrantStore(),
    fetch: siteFetch,
    resolveHost: async () => ["140.82.112.5"],
    now: () => NOW,
    vault4,
  };
  const call: World["call"] = (who, name, args = {}) => dispatchTool(who, name, args, deps);

  // Seed one entry through the real card flow for the workload canary.
  await requestCard({ client: plainIdentity, site: "api.example.com", account: "svc", kind: "api_key", reason: "seed" }, cards);
  const text = String(telegram[telegram.length - 1]?.payload.text ?? "");
  const token = /\/card\/([A-Za-z0-9_-]{43})/.exec(text)?.[1];
  assert.ok(token, "card token delivered");
  const filled = await submitCard(token, { secret: SECRET }, cards);
  assert.equal(filled.ok, true, JSON.stringify(filled));
  const entries = await listEntries({ site: "api.example.com" }, cards);
  assert.ok(entries.find((e) => e.account === "svc"), "seeded entry listed");

  return { deps, v4, services, ledger, ledgerStore, siteCalls, call };
}

/** Register the enrollment grant through the tool, bootstrapping the seat. */
async function bootstrap(w: World): Promise<void> {
  expectOk(await w.call(lyraIdentity, "esh_grant_present", { ...presentArgs(enrollmentGrant()) }));
}

function expectOk(r: GatewayResult): Record<string, unknown> {
  assert.equal(r.ok, true, JSON.stringify(r));
  if (!r.ok) throw new Error("unreachable");
  return r.data as Record<string, unknown>;
}
function expectFail(r: GatewayResult, error: string): void {
  assert.equal(r.ok, false, JSON.stringify(r));
  if (r.ok) throw new Error("unreachable");
  assert.equal(r.error, error, JSON.stringify(r));
}

describe("Vault 4 agent-delegated enrollment", () => {
  it("seat bootstrap: a verified enrollment-only grant binds its own seat; a forged or non-enrollment grant does not", async () => {
    const w = await makeWorld();
    assert.equal(await w.v4.getSeat("seat-lyra"), null);
    expectOk(await w.call(lyraIdentity, "esh_grant_present", { ...presentArgs(enrollmentGrant()) }));
    const seat = await w.v4.getSeat("seat-lyra");
    assert.ok(seat, "seat bootstrapped");
    assert.equal(seat.vouched, true);
    assert.equal(seat.oauthClientId, LYRA_CLIENT);
    assert.match(seat.createdBy, /^esh-grant-bootstrap:/);
    const envelope = await w.v4.getEnvelope("seat-lyra");
    assert.ok(envelope, "bootstrap envelope exists");
    assert.ok(envelope.actions.includes("service.enrollment"));
    assert.equal(envelope.maxTier, "T3");
    assert.equal((await w.v4.getGrant("grant-enroll-1"))?.uses, 0, "registration spends nothing");

    // Forged signature: no seat, no grant.
    const w2 = await makeWorld();
    expectFail(
      await w2.call(lyraIdentity, "esh_grant_present", { ...presentArgs(enrollmentGrant({ signature: "forged" })) }),
      "esh_grant_rejected",
    );
    assert.equal(await w2.v4.getSeat("seat-lyra"), null);

    // A non-enrollment grant for an unknown seat is denied exactly as before.
    const w3 = await makeWorld();
    expectFail(
      await w3.call(lyraIdentity, "esh_grant_present", {
        ...presentArgs(enrollmentGrant({ grantId: "grant-use-1", actions: ["entry.use"], tier: "T2", maxUses: 10 })),
      }),
      "esh_grant_rejected",
    );
    assert.equal(await w3.v4.getSeat("seat-lyra"), null);
  });

  it("end to end: grant-verified enrollment creates the capped agent envelope, ledgers, and the workload canary spends it", async () => {
    const w = await makeWorld();
    await bootstrap(w);
    const data = expectOk(await w.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }));
    assert.equal(data.created_by, "agent");
    const env = await w.services.getEnvelope("workload:echo");
    assert.ok(env, "service envelope exists");
    assert.deepEqual(env.actions, ["entry.use"]);
    assert.equal(env.entryIds, null);
    assert.equal(env.maxUses, 25);
    assert.equal(env.windowMs, 86_400_000);
    assert.equal(env.createdBy, "agent");
    assert.equal((await w.v4.getGrant("grant-enroll-1"))?.uses, 1, "exactly one grant use spent");

    const rows = await w.ledgerStore.scanAscending(0, 10_000);
    assert.ok(rows.some((r) => r.capability === "vault.esh.grant.use" && r.result === "ok"), "grant spend is on the chain");
    assert.ok(rows.some((r) => r.capability === "vault.esh.enrollment.set" && r.result === "ok"), "enrollment is on the chain");

    // The canary: the workload consumes under the new envelope with no
    // approval, and the spend lands on the service-use ledger rows.
    const before = w.siteCalls.length;
    expectOk(
      await w.call(echoWorkload, "entry_use", {
        site: "api.example.com",
        account: "svc",
        method: "GET",
        url_path: "/v1/status",
        task: "canary: prove the workload reaches the vault",
      }),
    );
    assert.equal(w.siteCalls.length, before + 1);
    assert.equal((await w.services.getEnvelope("workload:echo"))?.uses, 1);
    const rows2 = await w.ledgerStore.scanAscending(0, 10_000);
    assert.ok(rows2.some((r) => r.capability === "vault.esh.service.use" && r.result === "ok"), "service use is on the chain");
    assert.equal((await w.ledger.verify()).ok, true);
  });

  it("no grant, no enrollment: the handler refuses without a gate grant spend", async () => {
    const w = await makeWorld();
    await bootstrap(w);
    expectFail(await w.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope }), "esh_grant_required");
    assert.equal(await w.services.getEnvelope("workload:echo"), null);
    expectFail(
      await w.call(lyraIdentity, "service_envelope_revoke_agent", { client_id: "workload:echo" }),
      "esh_grant_required",
    );
    // A client with no seat at all gets the same refusal.
    expectFail(await w.call(plainIdentity, "service_envelope_set_agent", { ...targetEnvelope }), "esh_grant_required");
    assert.equal((await w.v4.getGrant("grant-enroll-1"))?.uses, 0);
  });

  it("wrong-scope grant and wrong session are denied by the gate and spend nothing", async () => {
    const w = await makeWorld();
    // Owner-seeded seat with an entry.use grant (the pre-existing flow).
    await w.v4.createSeatIdentity(
      ownerAssertion(),
      { seatId: "seat-lyra", oauthClientId: LYRA_CLIENT, vouched: true },
      NOW,
    );
    await w.v4.putEnvelope(
      ownerAssertion(),
      {
        seatId: "seat-lyra",
        oauthClientId: LYRA_CLIENT,
        actions: ["metadata.read", "counts.read", "card.request", "entry.use", "audit.read", "service.enrollment"],
        maxTier: "T3",
        entryIds: null,
      },
      NOW,
    );
    await w.v4.registerVerifiedGrant(
      enrollmentGrant({ grantId: "grant-use-1", actions: ["entry.use"], tier: "T2", maxUses: 10 }),
      NOW,
    );
    expectFail(
      await w.call(lyraIdentity, "service_envelope_set_agent", {
        ...targetEnvelope,
        esh_grant_id: "grant-use-1",
        esh_session_id: "session-lyra",
      }),
      "esh_denied",
    );
    assert.equal((await w.v4.getGrant("grant-use-1"))?.uses, 0);
    assert.equal(await w.services.getEnvelope("workload:echo"), null);

    // Right grant, wrong session.
    const w2 = await makeWorld();
    await bootstrap(w2);
    expectFail(
      await w2.call(lyraIdentity, "service_envelope_set_agent", {
        ...targetEnvelope,
        esh_grant_id: "grant-enroll-1",
        esh_session_id: "session-other",
      }),
      "esh_denied",
    );
    assert.equal((await w2.v4.getGrant("grant-enroll-1"))?.uses, 0);
    assert.equal(await w2.services.getEnvelope("workload:echo"), null);
  });

  it("cap violations are refused in the planner, before any grant use is spent", async () => {
    const w = await makeWorld();
    await bootstrap(w);
    const violations: Array<Record<string, unknown>> = [
      { ...targetEnvelope, max_uses: 26 },
      { ...targetEnvelope, max_uses: 0 },
      { ...targetEnvelope, window_ms: 86_400_001 },
      { ...targetEnvelope, window_ms: 59_999 },
      { ...targetEnvelope, actions: ["entry.use", "metadata.read"] },
      { ...targetEnvelope, actions: ["counts.read"] },
      { ...targetEnvelope, actions: ["service.enrollment"] },
      { ...targetEnvelope, actions: [] },
    ];
    for (const args of violations) {
      expectFail(
        await w.call(lyraIdentity, "service_envelope_set_agent", { ...args, ...grantArgs }),
        "enrollment_cap_violation",
      );
    }
    assert.equal((await w.v4.getGrant("grant-enroll-1"))?.uses, 0, "no violation spent a grant use");
    assert.equal(await w.services.getEnvelope("workload:echo"), null);
  });

  it("the agent path can never touch an owner-managed envelope; the owner path is unaffected", async () => {
    const w = await makeWorld();
    await bootstrap(w);
    // Owner creates the envelope through the existing owner path.
    await w.services.putEnvelope(
      ownerAssertion(),
      { clientId: "workload:echo", actions: ["entry.use"], entryIds: null, maxUses: 100, windowMs: 86_400_000 },
      NOW,
    );
    expectFail(
      await w.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }),
      "enrollment_denied",
    );
    expectFail(
      await w.call(lyraIdentity, "service_envelope_revoke_agent", { client_id: "workload:echo", ...grantArgs }),
      "enrollment_denied",
    );
    const env = await w.services.getEnvelope("workload:echo");
    assert.ok(env && env.revokedAtMs == null && env.maxUses === 100, "owner envelope untouched");
    // The owner revoke still works.
    assert.equal(await w.services.revokeEnvelope(ownerAssertion(), "workload:echo", NOW), true);

    // Agent creates -> owner replaces -> agent is locked out for good.
    const w2 = await makeWorld();
    await bootstrap(w2);
    expectOk(await w2.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }));
    await w2.services.putEnvelope(
      ownerAssertion(),
      { clientId: "workload:echo", actions: ["entry.use"], entryIds: null, maxUses: 50, windowMs: 86_400_000 },
      NOW,
    );
    expectFail(
      await w2.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }),
      "enrollment_denied",
    );
    expectFail(
      await w2.call(lyraIdentity, "service_envelope_revoke_agent", { client_id: "workload:echo", ...grantArgs }),
      "enrollment_denied",
    );

    // Owner revokes an agent envelope -> the agent cannot re-create it.
    const w3 = await makeWorld();
    await bootstrap(w3);
    expectOk(await w3.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }));
    assert.equal(await w3.services.revokeEnvelope(ownerAssertion(), "workload:echo", NOW), true);
    expectFail(
      await w3.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }),
      "enrollment_denied",
    );
  });

  it("agent revoke works on an agent-created envelope and stops the workload path", async () => {
    const w = await makeWorld();
    await bootstrap(w);
    expectOk(await w.call(lyraIdentity, "service_envelope_set_agent", { ...targetEnvelope, ...grantArgs }));
    const data = expectOk(
      await w.call(lyraIdentity, "service_envelope_revoke_agent", { client_id: "workload:echo", ...grantArgs }),
    );
    assert.equal(data.revoked, true);
    assert.equal((await w.v4.getGrant("grant-enroll-1"))?.uses, 2, "set + revoke spent two uses");
    const env = await w.services.getEnvelope("workload:echo");
    assert.ok(env && env.revokedAtMs != null, "envelope revoked");
    // The workload no longer consumes silently: it falls back to approval.
    expectFail(
      await w.call(echoWorkload, "entry_use", {
        site: "api.example.com",
        account: "svc",
        method: "GET",
        url_path: "/v1/status",
        task: "canary after revoke",
      }),
      "approval_required",
    );
    assert.equal(w.siteCalls.length, 0);
  });
});

after(() => {
  resetOwnerAssertionsForTests();
});
