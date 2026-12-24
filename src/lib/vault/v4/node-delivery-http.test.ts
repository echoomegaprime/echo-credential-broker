/** Node delivery HTTP surface. Synthetic identities, a fake backend and memory stores only. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { FakeVaultBackend } from "../backend.ts";
import { MemoryCardStore, MemoryEntryStore, type CardsDeps, type EntryKind } from "../v2/cards.ts";
import type { ClientIdentity } from "../v2/contracts.ts";
import { CLAIM_CAPABILITY, handleNodeDeliveryClaim, handleNodeDeliveryList, type NodeDeliveryDeps } from "./node-delivery-http.ts";
import { MemoryNodeDeliveryStore } from "./node-delivery.ts";
import type { OwnerAssertion } from "./vault4-policy.ts";

const NOW = Date.UTC(2026, 11, 24, 6, 0, 0);
const SECRET = "synthetic-delivery-value-000111222";
const NODE = "workload:arcana-store";
const owner: OwnerAssertion = { subject: "owner:test", method: "webauthn", authenticatedAtMs: NOW - 1000, assertionId: "synthetic" };
const identities: Record<string, ClientIdentity> = {
  node: { client_id: NODE, name: "store", kind: "workload", scopes: [] },
  other: { client_id: "workload:other", name: "other", kind: "workload", scopes: [] },
  agent: { client_id: "client-agent", name: "agent", kind: "oauth", scopes: ["vault.read"] } as ClientIdentity,
};

async function world(kind: EntryKind = "api_key") {
  const entries = new MemoryEntryStore();
  const backend = new FakeVaultBackend();
  const id = `ve_${"a".repeat(32)}`;
  await entries.insert({
    id, site: "stripe.com", account: "arcana", purpose: "test", label: "stripe.com — arcana — test", kind,
    fingerprint: createHash("sha256").update(SECRET).digest("hex").slice(0, 8), secret_length: SECRET.length, nowIso: new Date(NOW).toISOString(),
  } as Parameters<MemoryEntryStore["insert"]>[0]);
  await backend.put(`echo_vault_entry_${id}`, "entry", SECRET, "test", "synthetic fixture for the node delivery test suite, no real credential");
  const rows: Array<Record<string, unknown>> = [];
  const state: { now: number; ledgerDown: boolean; peer: string | undefined } = { now: NOW, ledgerDown: false, peer: "127.0.0.1" };
  const cards: CardsDeps = {
    entries, cards: new MemoryCardStore(), backend,
    ledger: async (row) => {
      if (state.ledgerDown) throw new Error("down");
      rows.push(row as unknown as Record<string, unknown>);
    },
  };
  const deliveries = new MemoryNodeDeliveryStore((a) => a.assertionId === "synthetic");
  const deps: NodeDeliveryDeps = {
    deliveries, cards, now: () => state.now, peer: () => state.peer,
    authenticate: (h) => identities[(h.get("authorization") ?? "").replace("Bearer ", "")] ?? null,
  };
  const approve = () => deliveries.createDelivery(owner, { entryId: id, nodeClientId: NODE, serviceName: "echo-arcana-store", ttlMs: 60_000 }, NOW);
  const post = (path: string, who: string, body: unknown, headers: Record<string, string> = {}) => {
    const request = new Request(`http://127.0.0.1:8080${path}`, { method: "POST", headers: { authorization: `Bearer ${who}`, ...headers }, body: JSON.stringify(body) });
    return path.endsWith("/claim") ? handleNodeDeliveryClaim(request, deps) : handleNodeDeliveryList(request, deps);
  };
  const claim = (who: string, delivery_id: unknown, headers?: Record<string, string>) => post("/api/node/deliveries/claim", who, { delivery_id }, headers);
  return { rows, state, deliveries, approve, post, claim, id };
}

describe("node delivery HTTP", () => {
  it("gives an approved key to its own node once, and records it without the value", async () => {
    const w = await world();
    const d = await w.approve();
    const listed = await (await w.post("/api/node/deliveries", "node", {})).json();
    assert.deepEqual(listed.deliveries.map((x: { delivery_id: string }) => x.delivery_id), [d.deliveryId]);
    assert.equal(JSON.stringify(listed).includes(SECRET), false);
    const res = await w.claim("node", d.deliveryId);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal((await res.json()).secret, SECRET);
    assert.equal((await w.claim("node", d.deliveryId)).status, 409);
    assert.deepEqual((await (await w.post("/api/node/deliveries", "node", {})).json()).deliveries, []);
    assert.equal(w.rows.length, 1);
    assert.equal(w.rows[0].capability, CLAIM_CAPABILITY);
    assert.equal(w.rows[0].approval_id, d.deliveryId);
    assert.equal(JSON.stringify(w.rows).includes(SECRET), false);
  });
  it("two claims at once give one value", async () => {
    const w = await world();
    const d = await w.approve();
    const out = await Promise.all([1, 2, 3].map(() => w.claim("node", d.deliveryId)));
    assert.deepEqual(out.map((r) => r.status).sort(), [200, 409, 409]);
  });
  it("another node, an agent and a stranger get nothing and spend nothing", async () => {
    const w = await world();
    const d = await w.approve();
    assert.equal((await w.claim("other", d.deliveryId)).status, 409);
    assert.equal((await w.claim("agent", d.deliveryId)).status, 401);
    assert.equal((await w.claim("nobody", d.deliveryId)).status, 401);
    assert.deepEqual((await (await w.post("/api/node/deliveries", "other", {})).json()).deliveries, []);
    assert.equal((await w.claim("node", d.deliveryId)).status, 200);
  });
  it("refuses anything that did not come from this machine", async () => {
    const w = await world();
    const d = await w.approve();
    const relayed: Array<Record<string, string>> = [
      { "cf-ray": "1" }, { "cf-connecting-ip": "203.0.113.7" }, { "x-forwarded-for": "127.0.0.1" }, { origin: "http://localhost" }, { host: "vault.example.com" }, { host: "127.0.0.1.example.com" },
    ];
    for (const headers of relayed) {
      const res = await w.claim("node", d.deliveryId, headers);
      assert.equal(res.status, 404, JSON.stringify(headers));
    }
    // Another device can send any header it likes, but not another address.
    for (const peer of ["192.168.1.50", "100.85.253.44", "::ffff:192.168.1.50", "127.0.0.1.example.com", "", undefined]) {
      w.state.peer = peer;
      assert.equal((await w.claim("node", d.deliveryId, { host: "127.0.0.1:8355" })).status, 404, String(peer));
    }
    w.state.peer = "::ffff:127.0.0.1";
    assert.equal((await w.claim("node", d.deliveryId)).status, 200);
  });
  it("expired, revoked and malformed deliveries give nothing", async () => {
    const w = await world();
    const a = await w.approve();
    const b = await w.approve();
    await w.deliveries.revokeDelivery(owner, b.deliveryId, NOW);
    assert.equal((await w.claim("node", b.deliveryId)).status, 409);
    w.state.now = NOW + 61_000;
    assert.equal((await w.claim("node", a.deliveryId)).status, 409);
    for (const bad of [undefined, 1, "x", "dlv_1", `dlv_${"0".repeat(32)} `]) assert.equal((await w.claim("node", bad)).status, 400);
    assert.equal(w.rows.length, 0);
  });
  it("no value leaves when the ledger is down, and the delivery stays spent", async () => {
    const w = await world();
    const d = await w.approve();
    w.state.ledgerDown = true;
    const res = await w.claim("node", d.deliveryId);
    assert.equal(res.status, 503);
    assert.equal((await res.text()).includes(SECRET), false);
    w.state.ledgerDown = false;
    assert.equal((await w.claim("node", d.deliveryId)).status, 409);
  });
  it("never delivers a cookie jar, a password or an operator secret", async () => {
    for (const kind of ["cookie", "password", "operator_secret"] as EntryKind[]) {
      const w = await world(kind);
      const d = await w.approve();
      const res = await w.claim("node", d.deliveryId);
      assert.equal(res.status, 503, kind);
      assert.equal((await res.text()).includes(SECRET), false);
    }
  });
});
