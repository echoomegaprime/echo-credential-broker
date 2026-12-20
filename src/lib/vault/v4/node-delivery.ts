/**
 * Vault 4.0 node delivery (DESIGN.md "LoadCredential node delivery"):
 * Mode B of the service-consumption path, for providers that require the
 * service itself to present a key.
 *
 * Flow, and where this module stops:
 *   1. The owner approves the exact entry + node + service + expiry
 *      (createDelivery — fresh verified owner assertion, every time; an
 *      ESH grant can never approve a delivery).
 *   2. The enrolled node agent authenticates to the broker with its
 *      workload token (workload.ts) and claims the delivery ONCE
 *      (claimDelivery — one conditional update: unclaimed, unrevoked,
 *      unexpired, and the claiming client_id must be the delivery's
 *      node). Only after a successful claim may the broker-side caller
 *      resolve the entry's secret through the existing server-internal
 *      EntryVault.readSecret seam and hand it to the node agent over that
 *      same authenticated channel.
 *   3. The node agent writes a root-owned 0400 file by temp-file + atomic
 *      rename on a data drive; systemd LoadCredential places it in the
 *      service's memory ($CREDENTIALS_DIRECTORY). Revocation/expiry
 *      removes the file; the restart/reload is an explicit, logged step.
 *
 * This module stores delivery RECORDS only — never a credential value —
 * and it is deliberately not a gateway tool: no AI-facing surface may
 * claim a delivery. The broker-side HTTP route that composes claim +
 * readSecret for node agents is a deploy step (see the PR's
 * deploy-readiness section); the record + claim semantics are built and
 * tested here.
 */
import { randomBytes } from "node:crypto";
import type { Sql } from "../../db.ts";
import { Denied, requireFreshOwner, type OwnerAssertion } from "./vault4-policy.ts";
import type { OwnerVerifier } from "./vault4-store.ts";

export const MAX_DELIVERY_TTL_MS = 24 * 60 * 60 * 1000; // deliveries are short-lived

export interface NodeDeliveryRecord {
  deliveryId: string;
  entryId: string;
  nodeClientId: string;
  serviceName: string;
  createdBy: string;
  createdAtMs: number;
  expiresAtMs: number;
  claimedAtMs: number | null;
  revokedAtMs: number | null;
}

export interface NodeDeliveryStore {
  readonly kind: "memory" | "sql";
  getDelivery(deliveryId: string): Promise<NodeDeliveryRecord | null>;
  listDeliveries(nodeClientId: string): Promise<NodeDeliveryRecord[]>;
  /** Owner-only. Fresh verified owner assertion, every time. */
  createDelivery(
    owner: OwnerAssertion | null | undefined,
    args: { entryId: string; nodeClientId: string; serviceName: string; ttlMs: number },
    nowMs: number,
  ): Promise<NodeDeliveryRecord>;
  /** Owner-only. False when unknown or already revoked. */
  revokeDelivery(
    owner: OwnerAssertion | null | undefined,
    deliveryId: string,
    nowMs: number,
  ): Promise<boolean>;
  /**
   * The node agent's one claim. Succeeds exactly once, only for the
   * delivery's own node client, only before expiry. Throws Denied
   * otherwise. Returns the record; resolving the secret is the caller's
   * separate, server-internal step (see header).
   */
  claimDelivery(args: { deliveryId: string; nodeClientId: string; nowMs: number }): Promise<NodeDeliveryRecord>;
}

function isTextId(value: unknown, max: number): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= max &&
    !/\s/.test(value) &&
    [...value].every((c) => {
      const n = c.codePointAt(0) ?? 0;
      return n > 0x1f && n !== 0x7f;
    })
  );
}
function checkId(value: unknown, field: string): string {
  if (!isTextId(value, 200)) throw new Denied(`invalid ${field}`);
  return value;
}
function checkTime(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0)
    throw new Denied(`invalid ${field}`);
  return value;
}

interface Backend {
  read(deliveryId: string): Promise<NodeDeliveryRecord | null>;
  readForNode(nodeClientId: string): Promise<NodeDeliveryRecord[]>;
  insert(rec: NodeDeliveryRecord): Promise<void>;
  revoke(deliveryId: string, nowMs: number): Promise<boolean>;
  claim(deliveryId: string, nodeClientId: string, nowMs: number): Promise<NodeDeliveryRecord | null>;
}

const clone = (r: NodeDeliveryRecord): NodeDeliveryRecord => ({ ...r });

class NodeDeliveryStoreBase implements NodeDeliveryStore {
  readonly kind: "memory" | "sql";
  private readonly backend: Backend;
  private readonly verifyOwner?: OwnerVerifier;

  constructor(kind: "memory" | "sql", backend: Backend, verifyOwner?: OwnerVerifier) {
    this.kind = kind;
    this.backend = backend;
    this.verifyOwner = verifyOwner;
  }

  async getDelivery(deliveryId: string): Promise<NodeDeliveryRecord | null> {
    return this.backend.read(checkId(deliveryId, "delivery id"));
  }
  async listDeliveries(nodeClientId: string): Promise<NodeDeliveryRecord[]> {
    return this.backend.readForNode(checkId(nodeClientId, "node client id"));
  }

  private async requireOwner(
    owner: OwnerAssertion | null | undefined,
    nowMs: number,
  ): Promise<OwnerAssertion> {
    checkTime(nowMs, "time");
    if (!this.verifyOwner) throw new Denied("owner verifier is not configured");
    if (!owner) throw new Denied("owner authentication required");
    if (owner.method !== "webauthn") throw new Denied("owner authentication must be WebAuthn");
    checkId(owner.subject, "owner subject");
    checkId(owner.assertionId, "owner assertion id");
    let verified = false;
    try {
      verified = (await this.verifyOwner(owner)) === true;
    } catch {
      verified = false;
    }
    requireFreshOwner(owner, nowMs, () => verified);
    return owner;
  }

  async createDelivery(
    owner: OwnerAssertion | null | undefined,
    args: { entryId: string; nodeClientId: string; serviceName: string; ttlMs: number },
    nowMs: number,
  ): Promise<NodeDeliveryRecord> {
    const o = await this.requireOwner(owner, nowMs);
    checkId(args.entryId, "entry id");
    checkId(args.nodeClientId, "node client id");
    if (!args.nodeClientId.startsWith("workload:"))
      throw new Denied("node client id must be an enrolled workload identity");
    if (typeof args.serviceName !== "string" || !/^[a-z0-9][a-z0-9._-]{0,199}$/.test(args.serviceName))
      throw new Denied("invalid service name");
    if (!Number.isInteger(args.ttlMs) || args.ttlMs <= 0 || args.ttlMs > MAX_DELIVERY_TTL_MS)
      throw new Denied("delivery TTL out of bounds");
    const rec: NodeDeliveryRecord = {
      deliveryId: `dlv_${randomBytes(16).toString("hex")}`,
      entryId: args.entryId,
      nodeClientId: args.nodeClientId,
      serviceName: args.serviceName,
      createdBy: o.subject,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + args.ttlMs,
      claimedAtMs: null,
      revokedAtMs: null,
    };
    await this.backend.insert(rec);
    return clone(rec);
  }

  async revokeDelivery(
    owner: OwnerAssertion | null | undefined,
    deliveryId: string,
    nowMs: number,
  ): Promise<boolean> {
    await this.requireOwner(owner, nowMs);
    return this.backend.revoke(checkId(deliveryId, "delivery id"), nowMs);
  }

  async claimDelivery(args: {
    deliveryId: string;
    nodeClientId: string;
    nowMs: number;
  }): Promise<NodeDeliveryRecord> {
    checkTime(args.nowMs, "time");
    checkId(args.deliveryId, "delivery id");
    checkId(args.nodeClientId, "node client id");
    const claimed = await this.backend.claim(args.deliveryId, args.nodeClientId, args.nowMs);
    if (!claimed) throw new Denied("delivery not claimable (unknown, wrong node, claimed, revoked or expired)");
    return claimed;
  }
}

function memoryBackend(): Backend {
  const rows = new Map<string, NodeDeliveryRecord>();
  return {
    async read(deliveryId) {
      const r = rows.get(deliveryId);
      return r ? clone(r) : null;
    },
    async readForNode(nodeClientId) {
      return [...rows.values()]
        .filter((r) => r.nodeClientId === nodeClientId)
        .sort((a, b) => a.createdAtMs - b.createdAtMs || a.deliveryId.localeCompare(b.deliveryId))
        .map(clone);
    },
    async insert(rec) {
      rows.set(rec.deliveryId, clone(rec));
    },
    async revoke(deliveryId, nowMs) {
      const r = rows.get(deliveryId);
      if (!r || r.revokedAtMs != null) return false;
      r.revokedAtMs = nowMs;
      return true;
    },
    // No await in this body: check and claim are one synchronous step.
    async claim(deliveryId, nodeClientId, nowMs) {
      const r = rows.get(deliveryId);
      if (
        !r ||
        r.nodeClientId !== nodeClientId ||
        r.claimedAtMs != null ||
        r.revokedAtMs != null ||
        r.expiresAtMs <= nowMs
      )
        return null;
      r.claimedAtMs = nowMs;
      return clone(r);
    },
  };
}

export class MemoryNodeDeliveryStore extends NodeDeliveryStoreBase {
  constructor(verifyOwner?: OwnerVerifier) {
    super("memory", memoryBackend(), verifyOwner);
  }
}

type SqlQuery = Pick<Sql, "query">;
type Row = Record<string, unknown>;

function num(v: unknown): number {
  return typeof v === "bigint" ? Number(v) : Number(v);
}
function numOrNull(v: unknown): number | null {
  return v === null || v === undefined ? null : num(v);
}
const rowToRecord = (r: Row): NodeDeliveryRecord => ({
  deliveryId: String(r.delivery_id),
  entryId: String(r.entry_id),
  nodeClientId: String(r.node_client_id),
  serviceName: String(r.service_name),
  createdBy: String(r.created_by),
  createdAtMs: num(r.created_at),
  expiresAtMs: num(r.expires_at),
  claimedAtMs: numOrNull(r.claimed_at),
  revokedAtMs: numOrNull(r.revoked_at),
});

function sqlBackend(getSql: () => Promise<SqlQuery>): Backend {
  const q = async (text: string, params: unknown[] = []): Promise<Row[]> =>
    (await getSql()).query<Row>(text, params);
  return {
    async read(deliveryId) {
      const rows = await q("select * from vault_node_deliveries where delivery_id = $1", [deliveryId]);
      return rows[0] ? rowToRecord(rows[0]) : null;
    },
    async readForNode(nodeClientId) {
      const rows = await q(
        "select * from vault_node_deliveries where node_client_id = $1 order by created_at, delivery_id",
        [nodeClientId],
      );
      return rows.map(rowToRecord);
    },
    async insert(rec) {
      await q(
        `insert into vault_node_deliveries
           (delivery_id, entry_id, node_client_id, service_name, created_by,
            created_at, expires_at, claimed_at, revoked_at)
         values ($1, $2, $3, $4, $5, $6, $7, null, null)`,
        [
          rec.deliveryId,
          rec.entryId,
          rec.nodeClientId,
          rec.serviceName,
          rec.createdBy,
          rec.createdAtMs,
          rec.expiresAtMs,
        ],
      );
    },
    async revoke(deliveryId, nowMs) {
      const rows = await q(
        `update vault_node_deliveries set revoked_at = $2
          where delivery_id = $1 and revoked_at is null returning delivery_id`,
        [deliveryId, nowMs],
      );
      return rows.length === 1;
    },
    async claim(deliveryId, nodeClientId, nowMs) {
      const rows = await q(
        `update vault_node_deliveries set claimed_at = $3
          where delivery_id = $1 and node_client_id = $2
            and claimed_at is null and revoked_at is null and expires_at > $3::bigint
         returning *`,
        [deliveryId, nodeClientId, nowMs],
      );
      return rows[0] ? rowToRecord(rows[0]) : null;
    },
  };
}

export class SqlNodeDeliveryStore extends NodeDeliveryStoreBase {
  constructor(opts: { verifyOwner?: OwnerVerifier; getSql?: () => Promise<SqlQuery> } = {}) {
    const getSql =
      opts.getSql ??
      (async () => {
        const db = await import("../../db.ts");
        return db.getSql();
      });
    super("sql", sqlBackend(getSql), opts.verifyOwner);
  }
}
