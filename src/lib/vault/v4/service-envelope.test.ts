/**
 * Vault 4.0 service envelopes + node deliveries: one behavioural suite
 * against the memory stores and the SQL stores on PGlite with the real
 * migrations/0016 file. Synthetic identities and assertions only; no
 * network, no credential values anywhere.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, describe, it } from "node:test";
import { Denied, type OwnerAssertion } from "./vault4-policy.ts";
import {
  MemoryServiceEnvelopeStore,
  SqlServiceEnvelopeStore,
  type ServiceEnvelope,
  type ServiceEnvelopeStore,
} from "./service-envelope.ts";
import {
  MemoryNodeDeliveryStore,
  SqlNodeDeliveryStore,
  type NodeDeliveryStore,
} from "./node-delivery.ts";

const NOW = Date.UTC(2026, 11, 14, 10, 0, 0);
const DAY = 86_400_000;
const ENTRY = `ve_${"1".repeat(32)}`;
const OTHER_ENTRY = `ve_${"2".repeat(32)}`;
const CLIENT = "workload:fusion-worker";

const owner = (o: Partial<OwnerAssertion> = {}): OwnerAssertion => ({
  subject: "owner:0123456789ab",
  method: "webauthn",
  authenticatedAtMs: NOW - 1_000,
  assertionId: "synthetic-owner-assertion",
  ...o,
});
const verifyOwner = (a: OwnerAssertion) => a.assertionId === "synthetic-owner-assertion";

const envelope = (o: Partial<ServiceEnvelope> = {}): ServiceEnvelope => ({
  clientId: CLIENT,
  actions: ["entry.use", "metadata.read"],
  entryIds: [ENTRY],
  maxUses: 3,
  windowMs: DAY,
  ...o,
});

interface Fixture {
  services: ServiceEnvelopeStore;
  deliveries: NodeDeliveryStore;
}
type Make = () => Promise<Fixture>;

function runSuite(name: string, make: Make): void {
  describe(`service consumption — ${name}`, () => {
    it("owner-only admin: no assertion, stale assertion and unverified assertion all deny", async () => {
      const { services } = await make();
      await assert.rejects(services.putEnvelope(null, envelope(), NOW), Denied);
      await assert.rejects(
        services.putEnvelope(owner({ authenticatedAtMs: NOW - 10 * 60_000 }), envelope(), NOW),
        Denied,
      );
      await assert.rejects(
        services.putEnvelope(owner({ assertionId: "forged" }), envelope(), NOW),
        Denied,
      );
      await assert.rejects(services.revokeEnvelope(null, CLIENT, NOW), Denied);
    });

    it("an envelope cannot contain an admin action", async () => {
      const { services } = await make();
      await assert.rejects(
        services.putEnvelope(owner(), envelope({ actions: ["entry.use", "scope.admin"] }), NOW),
        Denied,
      );
    });

    it("in-envelope use spends; entry scope and action scope deny without spending", async () => {
      const { services } = await make();
      await services.putEnvelope(owner(), envelope(), NOW);
      const first = await services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: ENTRY, nowMs: NOW });
      assert.equal(first.uses, 1);
      await assert.rejects(
        services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: OTHER_ENTRY, nowMs: NOW }),
        Denied,
      );
      await assert.rejects(
        services.authorizeServiceUse({ clientId: CLIENT, action: "audit.read", entryId: ENTRY, nowMs: NOW }),
        Denied,
      );
      await assert.rejects(
        services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: null, nowMs: NOW }),
        Denied,
      );
      assert.equal((await services.getEnvelope(CLIENT))?.uses, 1);
    });

    it("the budget is a hard cap and refills only when the window rolls", async () => {
      const { services } = await make();
      await services.putEnvelope(owner(), envelope(), NOW);
      for (let i = 0; i < 3; i++) {
        await services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: ENTRY, nowMs: NOW + i });
      }
      await assert.rejects(
        services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: ENTRY, nowMs: NOW + 3 }),
        Denied,
      );
      const rolled = await services.authorizeServiceUse({
        clientId: CLIENT,
        action: "entry.use",
        entryId: ENTRY,
        nowMs: NOW + DAY,
      });
      assert.equal(rolled.uses, 1);
      assert.equal(rolled.windowStartMs, NOW + DAY);
    });

    it("parallel spends cannot pass the budget together", async () => {
      const { services } = await make();
      await services.putEnvelope(owner(), envelope(), NOW);
      const results = await Promise.allSettled(
        Array.from({ length: 10 }, () =>
          services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: ENTRY, nowMs: NOW }),
        ),
      );
      assert.equal(results.filter((r) => r.status === "fulfilled").length, 3);
      assert.equal((await services.getEnvelope(CLIENT))?.uses, 3);
    });

    it("a revoked envelope denies; an unknown client denies", async () => {
      const { services } = await make();
      await assert.rejects(
        services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: ENTRY, nowMs: NOW }),
        Denied,
      );
      await services.putEnvelope(owner(), envelope(), NOW);
      assert.equal(await services.revokeEnvelope(owner(), CLIENT, NOW), true);
      await assert.rejects(
        services.authorizeServiceUse({ clientId: CLIENT, action: "entry.use", entryId: ENTRY, nowMs: NOW }),
        Denied,
      );
    });

    it("deliveries: owner creates, only the named node claims, exactly once, before expiry", async () => {
      const { deliveries } = await make();
      await assert.rejects(
        deliveries.createDelivery(null, { entryId: ENTRY, nodeClientId: CLIENT, serviceName: "fusion-worker", ttlMs: 60_000 }, NOW),
        Denied,
      );
      const rec = await deliveries.createDelivery(
        owner(),
        { entryId: ENTRY, nodeClientId: CLIENT, serviceName: "fusion-worker", ttlMs: 60_000 },
        NOW,
      );
      await assert.rejects(
        deliveries.claimDelivery({ deliveryId: rec.deliveryId, nodeClientId: "workload:other-node", nowMs: NOW }),
        Denied,
      );
      const claimed = await deliveries.claimDelivery({ deliveryId: rec.deliveryId, nodeClientId: CLIENT, nowMs: NOW + 1 });
      assert.equal(claimed.claimedAtMs, NOW + 1);
      await assert.rejects(
        deliveries.claimDelivery({ deliveryId: rec.deliveryId, nodeClientId: CLIENT, nowMs: NOW + 2 }),
        Denied,
      );
    });

    it("deliveries: expired or revoked deliveries cannot be claimed; non-workload nodes are refused at creation", async () => {
      const { deliveries } = await make();
      await assert.rejects(
        deliveries.createDelivery(
          owner(),
          { entryId: ENTRY, nodeClientId: "oc_not_a_node", serviceName: "svc", ttlMs: 60_000 },
          NOW,
        ),
        Denied,
      );
      const short = await deliveries.createDelivery(
        owner(),
        { entryId: ENTRY, nodeClientId: CLIENT, serviceName: "svc", ttlMs: 1_000 },
        NOW,
      );
      await assert.rejects(
        deliveries.claimDelivery({ deliveryId: short.deliveryId, nodeClientId: CLIENT, nowMs: NOW + 1_000 }),
        Denied,
      );
      const rec = await deliveries.createDelivery(
        owner(),
        { entryId: ENTRY, nodeClientId: CLIENT, serviceName: "svc", ttlMs: 60_000 },
        NOW,
      );
      assert.equal(await deliveries.revokeDelivery(owner(), rec.deliveryId, NOW), true);
      await assert.rejects(
        deliveries.claimDelivery({ deliveryId: rec.deliveryId, nodeClientId: CLIENT, nowMs: NOW }),
        Denied,
      );
    });
  });
}

runSuite("memory stores", async () => ({
  services: new MemoryServiceEnvelopeStore(verifyOwner),
  deliveries: new MemoryNodeDeliveryStore(verifyOwner),
}));

let pglite: Promise<import("@electric-sql/pglite").PGlite> | null = null;
function pg() {
  pglite ??= (async () => {
    const { PGlite } = await import("@electric-sql/pglite");
    const instance = new PGlite();
    await instance.exec(
      readFileSync(
        new URL("../../../../migrations/0016_vault_service_consumption.sql", import.meta.url),
        "utf8",
      ),
    );
    return instance;
  })();
  return pglite;
}
runSuite("sql stores on PGlite", async () => {
  const instance = await pg();
  await instance.exec("delete from vault_node_deliveries; delete from vault_service_envelopes");
  const sql = {
    query: async <T>(text: string, params?: unknown[]) =>
      (await instance.query<T>(text, params)).rows,
  };
  const getSql = async () => sql;
  return {
    services: new SqlServiceEnvelopeStore({ verifyOwner, getSql }),
    deliveries: new SqlNodeDeliveryStore({ verifyOwner, getSql }),
  };
});

describe("vault4 migration 0016 — SQL constraints on their own", () => {
  it("refuses admin actions in a service envelope", async () => {
    const instance = await pg();
    await instance.exec("delete from vault_node_deliveries; delete from vault_service_envelopes");
    await assert.rejects(
      instance.query(
        `insert into vault_service_envelopes
           (client_id, actions, entry_ids, max_uses, window_ms, window_start,
            uses, created_by, created_at, updated_by, updated_at, revoked_at)
         values ('workload:x', '["scope.admin"]'::jsonb, null, 10, 60000, $1, 0, 'owner:x', $1, 'owner:x', $1, null)`,
        [NOW],
      ),
    );
  });
});

after(async () => {
  if (pglite) await (await pglite).close();
});
