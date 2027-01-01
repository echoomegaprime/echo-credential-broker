/**
 * Vault 4.0 gateway wiring tests: dispatchTool end-to-end with the v4
 * layer on. This is the test PR #35 could not have passed — it drives
 * the REAL gateway authorization path (plan → policy → ESH gate → run →
 * ledger) and proves the deny paths deny, the spend substitutes for the
 * Telegram approval, and a policy deny is never rescued by a grant.
 *
 * Everything is in-memory or faked (stores, Telegram, the entry's site).
 * Synthetic identities, grants and secrets only.
 */
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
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
import {
  enrollInjector,
  MemoryInjectTicketStore,
  MemoryInjectorStore,
  type InjectorDeps,
} from "../v2/injector.ts";
import { Ledger, MemoryLedgerStore } from "../v2/ledger.ts";
import { mintOwnerIdentity } from "../v2/owner-identity.ts";
import { MemoryRateLimitStore, setDefaultRateLimitStore } from "../v2/rate-limit-store.ts";
import { Denied, type EshGrant, type OwnerAssertion } from "./vault4-policy.ts";
import { MemoryVault4Store, type Vault4Store } from "./vault4-store.ts";
import { MemoryServiceEnvelopeStore } from "./service-envelope.ts";
import { MemoryNodeDeliveryStore } from "./node-delivery.ts";
import {
  ownerAssertionForSession,
  recordOwnerStepUp,
  resetOwnerAssertionsForTests,
  verifyRecordedOwnerAssertion,
} from "./owner-assertions.ts";
import type { Vault4GatewayDeps } from "./esh-gateway.ts";

setDefaultRateLimitStore(new MemoryRateLimitStore());

const NOW = Date.UTC(2026, 11, 19, 12, 0, 0);
const SECRET = "synthetic-entry-secret-0123456789";
const ENV: NodeJS.ProcessEnv = {
  TELEGRAM_BOT_TOKEN: "123456789:AAH_TESTONLY_bot_token_do_not_use_0123456789",
  ECHO_VAULT_APPROVER_TELEGRAM_ID: "424242",
  ECHO_VAULT_PUBLIC_URL: "https://vault.example.test",
  ECHO_VAULT_APPROVAL_HMAC_KEY: "test-only-approval-hmac-key-0123456789abcdef",
  ECHO_VAULT_TELEGRAM_WEBHOOK_SECRET: "test-only-webhook-secret",
};

const SEAT_CLIENT = "oc_seat_a";
const seatIdentity: ClientIdentity = {
  client_id: SEAT_CLIENT,
  name: "Seat A",
  kind: "oauth",
  scopes: ["vault.read", "vault.write", "audit.read"],
};
const plainIdentity: ClientIdentity = {
  client_id: "oc_plain",
  name: "Plain",
  kind: "oauth",
  scopes: ["vault.read", "vault.write", "audit.read"],
};
const workloadIdentity: ClientIdentity = {
  client_id: "workload:fusion-worker",
  name: "Fusion worker",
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

const grant = (o: Partial<EshGrant> = {}): EshGrant => {
  const g: EshGrant = {
    grantId: "grant-1",
    seatId: "seat-a",
    oauthClientId: SEAT_CLIENT,
    sessionId: "session-a",
    actions: ["entry.use", "metadata.read", "counts.read"],
    tier: "T2",
    issuedAtMs: NOW - 60_000,
    expiresAtMs: NOW + 3_600_000,
    maxUses: 10,
    uses: 0,
    entryIds: null,
    signature: "",
    ...o,
  };
  if (!o.signature) g.signature = `synthetic-sig-${g.grantId}`;
  return g;
};

interface World {
  deps: GatewayDeps;
  v4: Vault4Store;
  services: MemoryServiceEnvelopeStore;
  ledger: Ledger;
  ledgerStore: MemoryLedgerStore;
  siteCalls: Array<{ url: string; auth: string }>;
  entryId: string;
  otherEntryId: string;
  seed: (site: string, account: string, kind?: "api_key" | "password", secret?: string) => Promise<string>;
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

  // Seed two entries through the real card flow.
  const seed = async (
    site: string,
    account: string,
    kind: "api_key" | "password" = "api_key",
    secret: string = SECRET,
  ): Promise<string> => {
    await requestCard({ client: plainIdentity, site, account, kind, reason: "seed" }, cards);
    const text = String(telegram[telegram.length - 1]?.payload.text ?? "");
    const token = /\/card\/([A-Za-z0-9_-]{43})/.exec(text)?.[1];
    assert.ok(token, "card token delivered");
    const filled = await submitCard(token, { secret }, cards);
    assert.equal(filled.ok, true, JSON.stringify(filled));
    const entries = await listEntries({ site }, cards);
    const found = entries.find((e) => e.account === account && e.kind === kind);
    assert.ok(found, "seeded entry listed");
    return found.id;
  };
  const entryId = await seed("api.example.com", "svc");
  const otherEntryId = await seed("api.other.example.com", "svc");

  return { deps, v4, services, ledger, ledgerStore, siteCalls, entryId, otherEntryId, seed, call };
}

async function seedSeat(w: World, envelopeOverrides: Record<string, unknown> = {}): Promise<void> {
  await w.v4.createSeatIdentity(ownerAssertion(), { seatId: "seat-a", oauthClientId: SEAT_CLIENT, vouched: true }, NOW);
  await w.v4.putEnvelope(
    ownerAssertion(),
    {
      seatId: "seat-a",
      oauthClientId: SEAT_CLIENT,
      actions: ["metadata.read", "counts.read", "card.request", "entry.use", "audit.read"],
      maxTier: "T2",
      entryIds: null,
      ...envelopeOverrides,
    } as never,
    NOW,
  );
}

const useArgs = (w: World, extra: Record<string, unknown> = {}) => ({
  site: "api.example.com",
  account: "svc",
  method: "GET",
  url_path: "/v1/status",
  task: "check the service status",
  ...extra,
});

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

describe("Vault 4 gateway wiring", () => {
  it("an unbound client is completely unaffected by the v4 layer", async () => {
    const w = await makeWorld();
    expectOk(await w.call(plainIdentity, "entry_list", { site: "api.example.com" }));
    expectOk(await w.call(plainIdentity, "vault_status", {}));
  });

  it("grant presentation: registered only for its own client, only with a verifying signature", async () => {
    const w = await makeWorld();
    await seedSeat(w);
    const g = grant();
    // Another client cannot present seat-a's grant.
    expectFail(
      await w.call(plainIdentity, "esh_grant_present", { ...presentArgs(g) }),
      "esh_grant_client_mismatch",
    );
    // A signature the verifier rejects is refused at registration.
    expectFail(
      await w.call(seatIdentity, "esh_grant_present", { ...presentArgs(grant({ signature: "forged" })) }),
      "esh_grant_rejected",
    );
    const data = expectOk(await w.call(seatIdentity, "esh_grant_present", { ...presentArgs(g) }));
    assert.equal(data.grant_id, "grant-1");
    // Re-registration can never reset the cap.
    expectFail(await w.call(seatIdentity, "esh_grant_present", { ...presentArgs(g) }), "esh_grant_rejected");
  });

  it("in-envelope grant use executes with NO Telegram approval and spends exactly one use", async () => {
    const w = await makeWorld();
    await seedSeat(w);
    await w.v4.registerVerifiedGrant(grant(), NOW);
    const before = w.siteCalls.length;
    const data = expectOk(
      await w.call(seatIdentity, "entry_use", useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" })),
    );
    assert.ok(data.entry, "the entry_use result names the entry");
    assert.equal(w.siteCalls.length, before + 1);
    assert.equal(w.siteCalls[w.siteCalls.length - 1].auth, `Bearer ${SECRET}`);
    assert.equal((await w.v4.getGrant("grant-1"))?.uses, 1);
    const rows = await w.ledgerStore.scanAscending(0, 10_000);
    assert.ok(rows.some((r) => r.capability === "vault.esh.grant.use" && r.result === "ok"), "grant use is on the chain");
    assert.equal((await w.ledger.verify()).ok, true);
  });

  it("deny paths: every failed check denies, executes nothing, and spends nothing", async () => {
    const cases: Array<{
      name: string;
      setup: (w: World) => Promise<void>;
      args: (w: World) => Record<string, unknown>;
      who?: ClientIdentity;
    }> = [
      {
        name: "action outside the owner envelope",
        setup: async (w) => {
          await seedSeat(w, { actions: ["metadata.read"] });
          await w.v4.registerVerifiedGrant(grant(), NOW);
        },
        args: (w) => useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" }),
      },
      {
        name: "entry outside the grant's entry scope",
        setup: async (w) => {
          await seedSeat(w);
          await w.v4.registerVerifiedGrant(grant({ entryIds: [w.otherEntryId] }), NOW);
        },
        args: (w) => useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" }),
      },
      {
        name: "tier above the envelope ceiling",
        setup: async (w) => {
          await seedSeat(w, { maxTier: "T0" });
          await w.v4.registerVerifiedGrant(grant(), NOW);
        },
        args: (w) => useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" }),
      },
      {
        name: "wrong session",
        setup: async (w) => {
          await seedSeat(w);
          await w.v4.registerVerifiedGrant(grant(), NOW);
        },
        args: (w) => useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-b" }),
      },
      {
        name: "expired grant",
        setup: async (w) => {
          await seedSeat(w);
          await w.v4.registerVerifiedGrant(
            grant({ issuedAtMs: NOW - 7_200_000, expiresAtMs: NOW - 60_000 }),
            NOW - 7_200_000,
          );
        },
        args: (w) => useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" }),
      },
      {
        name: "unknown grant id",
        setup: async (w) => {
          await seedSeat(w);
        },
        args: (w) => useArgs(w, { esh_grant_id: "grant-nope", esh_session_id: "session-a" }),
      },
      {
        name: "grant presented by a client with no seat binding",
        setup: async () => {},
        args: (w) => useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" }),
        who: plainIdentity,
      },
    ];
    for (const c of cases) {
      const w = await makeWorld();
      await c.setup(w);
      const callsBefore = w.siteCalls.length;
      const res = await w.call(c.who ?? seatIdentity, "entry_use", c.args(w));
      assert.equal(res.ok, false, `${c.name}: ${JSON.stringify(res)}`);
      if (!res.ok) assert.equal(res.error, "esh_denied", c.name);
      assert.equal(w.siteCalls.length, callsBefore, `${c.name}: the site must not be called`);
      const g = await w.v4.getGrant("grant-1");
      assert.equal(g?.uses ?? 0, 0, `${c.name}: nothing may be spent`);
    }
  });

  it("grant exhaustion denies after the cap", async () => {
    const w = await makeWorld();
    await seedSeat(w);
    await w.v4.registerVerifiedGrant(grant({ maxUses: 2 }), NOW);
    const args = useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" });
    expectOk(await w.call(seatIdentity, "entry_use", args));
    expectOk(await w.call(seatIdentity, "entry_use", args));
    expectFail(await w.call(seatIdentity, "entry_use", args), "esh_denied");
    assert.equal((await w.v4.getGrant("grant-1"))?.uses, 2);
  });

  it("required tier: a below-tier grant never authorizes a higher-tier tool — no spend, no execution, no approval shortcut", async () => {
    const grantArgs = { esh_grant_id: "grant-1", esh_session_id: "session-a" };
    const transferArgs = {
      from_site: "api.example.com",
      to_site: "api.other.example.com",
      method: "POST",
      url_path: "/v1/receive",
      body: { api_key: "{{vault:source}}" },
      task: "hand the service key to the other service",
    };

    // T1 grant on an entry-use WRITE (the tool requires T2).
    {
      const w = await makeWorld();
      await seedSeat(w); // envelope maxTier T2: the T1 grant is inside it
      await w.v4.registerVerifiedGrant(grant({ tier: "T1", maxUses: 25 }), NOW);
      const callsBefore = w.siteCalls.length;
      const res = await w.call(seatIdentity, "entry_use", useArgs(w, { method: "POST", body: { x: 1 }, ...grantArgs }));
      assert.equal(res.ok, false, JSON.stringify(res));
      if (!res.ok) assert.equal(res.error, "esh_denied");
      assert.equal(w.siteCalls.length, callsBefore, "the site must not be called");
      assert.equal((await w.v4.getGrant("grant-1"))?.uses, 0, "nothing may be spent");
    }

    // T1 grant on entry_transfer (the tool requires T3).
    {
      const w = await makeWorld();
      await seedSeat(w);
      await w.v4.registerVerifiedGrant(grant({ tier: "T1", maxUses: 25 }), NOW);
      const callsBefore = w.siteCalls.length;
      const res = await w.call(seatIdentity, "entry_transfer", { ...transferArgs, ...grantArgs });
      assert.equal(res.ok, false, JSON.stringify(res));
      if (!res.ok) assert.equal(res.error, "esh_denied");
      assert.equal(w.siteCalls.length, callsBefore, "the destination must not be called");
      assert.equal((await w.v4.getGrant("grant-1"))?.uses, 0, "nothing may be spent");
    }

    // Even a T3 grant inside a T3 envelope cannot stand in for the owner on entry_create_key,
    // and a seat whose envelope stops below T3 cannot even ask.
    {
      const keyArgs = { service: "x.ai", account: "svc", team_id: "11111111-2222-4333-8444-555555555555", permissions: ["api-key:model:*"], new_account: "made", task: "make a key" };
      const w = await makeWorld();
      await seedSeat(w);
      await w.seed("x.ai", "svc", "api_key");
      await w.v4.registerVerifiedGrant(grant({ tier: "T3", maxUses: 1 }), NOW).catch(() => undefined);
      for (const args of [{ ...keyArgs, ...grantArgs }, keyArgs]) {
        const res = await w.call(seatIdentity, "entry_create_key", args);
        assert.equal(res.ok, false, JSON.stringify(res));
        if (!res.ok) assert.equal(res.error, "esh_denied");
      }
      assert.equal(w.siteCalls.length, 0, "the service must not be called");
      assert.equal((await w.v4.getGrant("grant-1"))?.uses ?? 0, 0, "nothing may be spent");
    }

    // T0 grant on entry_inject (the tool requires T3). Without the tier
    // check this spent a use and walked past the per-request Telegram
    // approval entry_inject otherwise demands.
    {
      const w = await makeWorld();
      await seedSeat(w);
      await w.seed("api.example.com", "svc", "password");
      await w.v4.registerVerifiedGrant(grant({ tier: "T0", maxUses: 50 }), NOW);
      const injector: InjectorDeps = {
        injectors: new MemoryInjectorStore(),
        tickets: new MemoryInjectTicketStore(),
        rateLimit: new MemoryRateLimitStore(),
        ledger: w.deps.ledger,
        cards: w.deps.cards,
        now: () => NOW,
      };
      const { x, y } = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
      await enrollInjector({ name: "browser", public_key_jwk: { kty: "EC", crv: "P-256", x, y } }, injector);
      const res = await dispatchTool(
        seatIdentity,
        "entry_inject",
        {
          site: "api.example.com",
          target_origin: "https://api.example.com",
          mode: "field",
          task: "sign in to the service",
          ...grantArgs,
        },
        { ...w.deps, injector },
      );
      assert.equal(res.ok, false, JSON.stringify(res));
      if (!res.ok) assert.equal(res.error, "esh_denied");
      assert.equal((await w.v4.getGrant("grant-1"))?.uses, 0, "nothing may be spent");
    }
  });

  it("required tier: a grant AT the required tier still spends and executes normally", async () => {
    // T2 grant on an entry-use write (T2 tool): exact tier.
    const w = await makeWorld();
    await seedSeat(w);
    await w.v4.registerVerifiedGrant(grant(), NOW); // the default grant is T2
    const callsBefore = w.siteCalls.length;
    expectOk(
      await w.call(seatIdentity, "entry_use", useArgs(w, {
        method: "POST",
        body: { x: 1 },
        esh_grant_id: "grant-1",
        esh_session_id: "session-a",
      })),
    );
    assert.equal(w.siteCalls.length, callsBefore + 1);
    assert.equal((await w.v4.getGrant("grant-1"))?.uses, 1);

    // T3 grant on entry_transfer (T3 tool): exact tier, envelope widened to match.
    const w2 = await makeWorld();
    await seedSeat(w2, { maxTier: "T3" });
    await w2.v4.registerVerifiedGrant(grant({ tier: "T3", maxUses: 5 }), NOW);
    const calls2 = w2.siteCalls.length;
    expectOk(
      await w2.call(seatIdentity, "entry_transfer", {
        from_site: "api.example.com",
        to_site: "api.other.example.com",
        method: "POST",
        url_path: "/v1/receive",
        body: { api_key: "{{vault:source}}" },
        task: "hand the service key to the other service",
        esh_grant_id: "grant-1",
        esh_session_id: "session-a",
      }),
    );
    assert.equal(w2.siteCalls.length, calls2 + 1);
    assert.equal((await w2.v4.getGrant("grant-1"))?.uses, 1);
  });

  it("seat-bound ceiling: outside the envelope denies even without a grant; no envelope denies outright", async () => {
    const w = await makeWorld();
    await seedSeat(w, { entryIds: [w.otherEntryId] });
    // No grant presented: policy would allow this read after consent, but
    // the entry is outside the seat's envelope — ceiling deny.
    expectFail(await w.call(seatIdentity, "entry_use", useArgs(w)), "esh_denied");

    const w2 = await makeWorld();
    await w2.v4.createSeatIdentity(ownerAssertion(), { seatId: "seat-a", oauthClientId: SEAT_CLIENT, vouched: true }, NOW);
    expectFail(await w2.call(seatIdentity, "entry_list", {}), "esh_denied");
    // vault_status is a mapped tool (counts.read): also denied with no envelope.
    expectFail(await w2.call(seatIdentity, "vault_status", {}), "esh_denied");
    // Unmapped tools are not governed by the envelope at all: the call
    // passes the ESH gate untouched (it fails later, on missing GitHub
    // wiring in this test world — never with esh_denied).
    const unmapped = await w2.call(seatIdentity, "github_get_user", {});
    assert.equal(unmapped.ok, false);
    if (!unmapped.ok) assert.notEqual(unmapped.error, "esh_denied");
  });

  it("a grant never rescues a policy deny, and the deny spends nothing", async () => {
    const w = await makeWorld();
    await seedSeat(w);
    await w.v4.registerVerifiedGrant(grant(), NOW);
    const noWrite: ClientIdentity = { ...seatIdentity, scopes: ["vault.read"] };
    const res = await w.call(noWrite, "entry_use", {
      ...useArgs(w, { method: "POST", body: { x: 1 }, esh_grant_id: "grant-1", esh_session_id: "session-a" }),
    });
    assert.equal(res.ok, false, JSON.stringify(res));
    if (!res.ok) assert.notEqual(res.error, "esh_denied");
    assert.equal((await w.v4.getGrant("grant-1"))?.uses, 0);
  });

  it("service envelope: in-envelope workload use needs no approval; the budget and scope bind", async () => {
    const w = await makeWorld();
    await w.services.putEnvelope(
      ownerAssertion(),
      { clientId: workloadIdentity.client_id, actions: ["entry.use"], entryIds: [w.entryId], maxUses: 2, windowMs: 86_400_000 },
      NOW,
    );
    expectOk(await w.call(workloadIdentity, "entry_use", useArgs(w)));
    expectOk(await w.call(workloadIdentity, "entry_use", useArgs(w)));
    assert.equal((await w.services.getEnvelope(workloadIdentity.client_id))?.uses, 2);
    // Budget spent: the call falls back to the approval path — it does
    // NOT execute silently.
    expectFail(await w.call(workloadIdentity, "entry_use", useArgs(w)), "approval_required");
    // Out-of-scope entry: same — never executed without owner authority.
    const w2 = await makeWorld();
    await w2.services.putEnvelope(
      ownerAssertion(),
      { clientId: workloadIdentity.client_id, actions: ["entry.use"], entryIds: [w2.otherEntryId], maxUses: 5, windowMs: 86_400_000 },
      NOW,
    );
    expectFail(await w2.call(workloadIdentity, "entry_use", useArgs(w2)), "approval_required");
    assert.equal(w2.siteCalls.length, 0);
  });

  it("admin tools: refused for agents, refused without a fresh owner assertion, work through the console path", async () => {
    const w = await makeWorld();
    // An ordinary OAuth agent gets the tier-3 policy deny.
    const asAgent = await w.call(seatIdentity, "admin_vault4_seat_create", {
      seat_id: "seat-x",
      oauth_client_id: "oc_x",
      vouched: true,
    });
    assert.equal(asAgent.ok, false, JSON.stringify(asAgent));
    assert.equal(await w.v4.getSeat("seat-x"), null);

    // The minted owner identity with a recorded fresh step-up works.
    resetOwnerAssertionsForTests();
    const ownerIdentity = mintOwnerIdentity("synthetic-passkey-credential");
    recordOwnerStepUp("session-1", ownerIdentity.client_id, NOW - 30_000);
    const deps: GatewayDeps = {
      ...w.deps,
      vault4: {
        store: new MemoryVault4Store({ verifyOwner: verifyRecordedOwnerAssertion, verifyEshGrant }),
        services: new MemoryServiceEnvelopeStore(verifyRecordedOwnerAssertion),
        deliveries: new MemoryNodeDeliveryStore(verifyRecordedOwnerAssertion),
        ownerAssertionFor: (identity) => ownerAssertionForSession("session-1", identity.client_id),
      },
    };
    const created = await dispatchTool(
      ownerIdentity,
      "admin_vault4_seat_create",
      { seat_id: "seat-x", oauth_client_id: "oc_x", vouched: true },
      deps,
    );
    expectOk(created);

    // A stale step-up (recorded 10 minutes before the gateway clock) is
    // refused by the store's freshness check.
    resetOwnerAssertionsForTests();
    recordOwnerStepUp("session-1", ownerIdentity.client_id, NOW - 10 * 60_000);
    const stale = await dispatchTool(
      ownerIdentity,
      "admin_vault4_seat_create",
      { seat_id: "seat-y", oauth_client_id: "oc_y", vouched: true },
      deps,
    );
    expectFail(stale, "esh_admin_denied");

    // No recorded assertion at all: refused before the store is reached.
    resetOwnerAssertionsForTests();
    const none = await dispatchTool(
      ownerIdentity,
      "admin_vault4_seat_create",
      { seat_id: "seat-z", oauth_client_id: "oc_z", vouched: true },
      deps,
    );
    expectFail(none, "owner_authentication_required");
  });

  it("the hash chain verifies after a mixed allow/deny session", async () => {
    const w = await makeWorld();
    await seedSeat(w);
    await w.v4.registerVerifiedGrant(grant({ maxUses: 1 }), NOW);
    const args = useArgs(w, { esh_grant_id: "grant-1", esh_session_id: "session-a" });
    expectOk(await w.call(seatIdentity, "entry_use", args));
    expectFail(await w.call(seatIdentity, "entry_use", args), "esh_denied");
    const verdict = await w.ledger.verify();
    assert.equal(verdict.ok, true, JSON.stringify(verdict));
    const rows = await w.ledgerStore.scanAscending(0, 10_000);
    assert.ok(rows.some((r) => r.capability === "vault.esh.grant.use" && r.result === "denied"));
    // No row anywhere carries the grant signature or the entry secret.
    const blob = JSON.stringify(rows);
    assert.equal(blob.includes("synthetic-sig"), false);
    assert.equal(blob.includes(SECRET), false);
  });
});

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

after(() => {
  resetOwnerAssertionsForTests();
});

void Denied;
