/**
 * HTTP surface for Vault 4.0 node deliveries (Mode B, node-delivery.ts):
 *
 *   POST /api/node/deliveries        {}                      -> this node's waiting deliveries (metadata)
 *   POST /api/node/deliveries/claim  { "delivery_id": "…" }  -> the credential, once
 *
 * The owner approves each delivery with a passkey: one entry, one node, one
 * service, at most 24 hours. Nothing here can create or widen an approval.
 *
 * Who may call: `Authorization: Bearer ewk_…` (workload.ts) only, and only from
 * the broker's own machine. The connection's own address must be loopback; a
 * header cannot say that, since the broker also listens on the network. A
 * request through a proxy or the public tunnel is refused too, before
 * authentication, because the answer holds the value.
 * This is not a gateway tool: no agent client can list or claim a delivery.
 *
 * Order in a claim: the delivery is spent first, atomically. Then the value is
 * read through cards.useEntry, the one read path, and the ledger row is
 * written. No value leaves when that row cannot be written. A failure after
 * the claim leaves the delivery spent, and the owner approves a new one.
 */
import { log } from "../log.ts";
import { registerSecretForRedaction } from "../redaction.ts";
import { ensureV2Configured } from "../v2/bootstrap.ts";
import { useEntry, type CardsDeps, type EntryKind } from "../v2/cards.ts";
import type { ClientIdentity } from "../v2/contracts.ts";
import { authenticateWorkload } from "../v2/workload.ts";
import { adminVault4Deps, defaultVault4Deps } from "./defaults.ts";
import type { NodeDeliveryRecord, NodeDeliveryStore } from "./node-delivery.ts";
import { Denied } from "./vault4-policy.ts";

export const CLAIM_CAPABILITY = "vault.node.delivery.claim";
const MAX_BODY_BYTES = 1024;
const DELIVERY_ID = /^dlv_[0-9a-f]{32}$/;
/** A cookie jar or an operator secret is never a service's key. */
const DELIVERABLE: ReadonlySet<EntryKind> = new Set<EntryKind>(["api_key", "oauth_token"]);
/** Any of these means that the request passed through something else on its way here. */
const RELAYED = ["cf-ray", "cf-connecting-ip", "x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded", "via", "origin"];
const LOCAL_HOST = /^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/;
const LOOPBACK = /^(127(\.\d{1,3}){3}|::1|::ffff:127(\.\d{1,3}){3})$/;
const HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } as const;

export interface NodeDeliveryDeps {
  deliveries?: NodeDeliveryStore;
  cards?: CardsDeps;
  now?: () => number;
  /** The address at the other end of the connection. Unknown means refused. */
  peer?: () => string | undefined;
  authenticate?: (headers: Headers) => ClientIdentity | null;
}

async function connectionAddress(): Promise<string | undefined> {
  const { getRequestIP } = await import("@tanstack/react-start/server");
  return getRequestIP();
}

const json = (status: number, body: unknown): Response => new Response(JSON.stringify(body), { status, headers: HEADERS });
const refuse = (status: number, error: string): Response => json(status, { ok: false, error });

type Prepared =
  | { client: ClientIdentity; body: Record<string, unknown>; store: NodeDeliveryStore; nowMs: number }
  | { response: Response };

async function prepare(request: Request, deps: NodeDeliveryDeps): Promise<Prepared> {
  if (request.method.toUpperCase() !== "POST") return { response: refuse(405, "method_not_allowed") };
  const host = request.headers.get("host") ?? new URL(request.url).host;
  const peer = deps.peer ? deps.peer() : await connectionAddress().catch(() => undefined);
  if (!peer || !LOOPBACK.test(peer)) return { response: refuse(404, "not_found") };
  if (!LOCAL_HOST.test(host) || RELAYED.some((h) => request.headers.has(h))) return { response: refuse(404, "not_found") };
  let store = deps.deliveries;
  if (!store) {
    ensureV2Configured();
    if (!defaultVault4Deps()) return { response: refuse(503, "unavailable") };
    store = adminVault4Deps().deliveries;
  }
  const client = (deps.authenticate ?? authenticateWorkload)(request.headers);
  if (!client || client.kind !== "workload") return { response: refuse(401, "invalid_token") };
  let body: unknown;
  try {
    const raw = Buffer.from(await request.arrayBuffer());
    if (raw.byteLength > MAX_BODY_BYTES) return { response: refuse(413, "request_too_large") };
    body = raw.byteLength ? JSON.parse(raw.toString("utf8")) : {};
  } catch {
    return { response: refuse(400, "invalid_request") };
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) return { response: refuse(400, "invalid_request") };
  return { client, body: body as Record<string, unknown>, store, nowMs: (deps.now ?? Date.now)() };
}

/** POST /api/node/deliveries */
export async function handleNodeDeliveryList(request: Request, deps: NodeDeliveryDeps = {}): Promise<Response> {
  try {
    const p = await prepare(request, deps);
    if ("response" in p) return p.response;
    const waiting = (await p.store.listDeliveries(p.client.client_id)).filter(
      (d) => d.claimedAtMs === null && d.revokedAtMs === null && d.expiresAtMs > p.nowMs,
    );
    return json(200, {
      ok: true,
      deliveries: waiting.map((d) => ({
        delivery_id: d.deliveryId,
        entry_id: d.entryId,
        service_name: d.serviceName,
        expires_at: new Date(d.expiresAtMs).toISOString(),
      })),
    });
  } catch {
    log.error("vault_node_delivery_list_failed", {});
    return refuse(503, "unavailable");
  }
}

/** POST /api/node/deliveries/claim */
export async function handleNodeDeliveryClaim(request: Request, deps: NodeDeliveryDeps = {}): Promise<Response> {
  try {
    const p = await prepare(request, deps);
    if ("response" in p) return p.response;
    const id = p.body.delivery_id;
    if (typeof id !== "string" || !DELIVERY_ID.test(id)) return refuse(400, "invalid_request");
    let claimed: NodeDeliveryRecord;
    try {
      claimed = await p.store.claimDelivery({ deliveryId: id, nodeClientId: p.client.client_id, nowMs: p.nowMs });
    } catch (err) {
      if (!(err instanceof Denied)) throw err;
      // One answer for unknown, other node, spent, revoked and expired.
      log.warn("vault_node_delivery_refused", { client_id: p.client.client_id });
      return refuse(409, "not_claimable");
    }
    const box: { secret: string | null } = { secret: null };
    try {
      await useEntry(
        claimed.entryId,
        p.client,
        `deliver to ${claimed.serviceName} on ${claimed.nodeClientId}`,
        (secret, meta) => {
          if (!DELIVERABLE.has(meta.kind)) throw new Error("kind_not_deliverable");
          registerSecretForRedaction(secret);
          box.secret = secret;
          return { delivered: true };
        },
        {
          ...deps.cards,
          decision: "escalate",
          tier: 2,
          approval_id: claimed.deliveryId,
          ledger: async (row) => {
            const sink = deps.cards?.ledger ?? (await import("../v2/ledger.ts")).appendLedger;
            await sink({ ...row, capability: CLAIM_CAPABILITY, resource: `${row.resource}#${claimed.serviceName}` });
          },
        },
      );
    } catch {
      box.secret = null;
    }
    if (box.secret === null) {
      log.warn("vault_node_delivery_failed", { client_id: p.client.client_id, entry_id: claimed.entryId });
      return refuse(503, "unavailable");
    }
    log.info("vault_node_delivery_claimed", { client_id: p.client.client_id, entry_id: claimed.entryId, service: claimed.serviceName });
    // Written directly: the redaction layer would blank the one value that this answer exists to carry.
    return json(200, { ok: true, delivery_id: claimed.deliveryId, entry_id: claimed.entryId, service_name: claimed.serviceName, secret: box.secret });
  } catch {
    log.error("vault_node_delivery_internal_error", {});
    return refuse(503, "unavailable");
  }
}
