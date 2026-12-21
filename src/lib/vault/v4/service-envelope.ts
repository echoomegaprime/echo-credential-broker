/**
 * Vault 4.0 service envelopes: the standing authorization for a workload
 * (daemon) identity — the service-consumption path.
 *
 * A daemon cannot do interactive OAuth and cannot answer per-request
 * Telegram approvals. Instead the owner sets ONE envelope per workload
 * client (this module's admin functions all require a fresh verified
 * owner assertion, exactly like seat envelopes). The one exception is
 * the owner's agent-delegated path (putEnvelopeByAgent /
 * revokeEnvelopeByAgent): an ESH grant spend on the service.enrollment
 * action substitutes for the assertion, and the shape it may write is
 * capped in code to entry.use / 25 uses / 24 h and marked created_by
 * "agent" — the owner console can still replace or revoke it at any
 * time, and the agent path can never touch an owner-managed envelope:
 *
 *   - which agent actions it may ever spend (agent actions only — the
 *     type and the 0016 CHECK both refuse admin actions),
 *   - an optional entry allow-list (null = every entry),
 *   - a finite use budget per window; when the window rolls the budget
 *     refills, and only then.
 *
 * `authorizeServiceUse` is the gateway call: policy first, then ONE
 * conditional spend (uses < max_uses inside the current window, envelope
 * unrevoked). Zero rows is a denial. A use is never refunded.
 *
 * Delivery modes for the consumption path (DESIGN.md):
 *   - Mode A, broker-injected use: entry_use / entry_transfer /
 *     credential_use / provider_request run inside the broker; the
 *     service never receives the credential. This is the mode a service
 *     envelope authorizes.
 *   - Mode B, node delivery (node-delivery.ts): for a provider that
 *     requires the service itself to present a key, an owner-approved
 *     delivery hands the value to the enrolled node agent over the
 *     broker's authenticated workload channel; the node agent writes a
 *     root-owned 0400 file and systemd LoadCredential places it in the
 *     service's memory. The value never transits an AI-facing API.
 */
import type { Sql } from "../../db.ts";
import {
  AGENT_ACTIONS,
  Denied,
  ENROLLMENT_ACTION,
  requireFreshOwner,
  type OwnerAssertion,
} from "./vault4-policy.ts";
import type { OwnerVerifier } from "./vault4-store.ts";

export interface ServiceEnvelope {
  clientId: string;
  actions: string[];
  entryIds: string[] | null; // null = owner chose all
  maxUses: number;
  windowMs: number;
}

export interface ServiceEnvelopeRecord extends ServiceEnvelope {
  windowStartMs: number;
  uses: number;
  createdBy: string;
  createdAtMs: number;
  updatedBy: string;
  updatedAtMs: number;
  revokedAtMs: number | null;
}

export interface ServiceSpend {
  clientId: string;
  action: string;
  uses: number;
  maxUses: number;
  windowStartMs: number;
}

export interface ServiceEnvelopeStore {
  readonly kind: "memory" | "sql";
  getEnvelope(clientId: string): Promise<ServiceEnvelopeRecord | null>;
  /** Owner-only create/replace. Agent actions only, fresh owner every time. */
  putEnvelope(
    owner: OwnerAssertion | null | undefined,
    envelope: ServiceEnvelope,
    nowMs: number,
  ): Promise<ServiceEnvelopeRecord>;
  /** Owner-only. False when the envelope is unknown or already revoked. */
  revokeEnvelope(
    owner: OwnerAssertion | null | undefined,
    clientId: string,
    nowMs: number,
  ): Promise<boolean>;
  /**
   * Agent-delegated create/replace (the caller's ESH grant spend is the
   * authorization — the gateway verifies and spends it BEFORE this runs).
   * Hard caps only (checkAgentServiceEnvelope): entry.use alone, at most
   * 25 uses per window, window at most 24 h. The row is marked
   * created_by "agent". Refuses to replace an owner-managed envelope.
   */
  putEnvelopeByAgent(envelope: ServiceEnvelope, nowMs: number): Promise<ServiceEnvelopeRecord>;
  /**
   * Agent-delegated revoke: only an agent-created envelope can be revoked
   * this way; an owner-managed envelope is refused, never silently
   * skipped. False when the envelope is unknown or already revoked.
   */
  revokeEnvelopeByAgent(clientId: string, nowMs: number): Promise<boolean>;
  /**
   * The gateway call for a workload identity: envelope policy, then one
   * atomic spend. Throws Denied on every refusal, including a spend that
   * changed zero rows.
   */
  authorizeServiceUse(args: {
    clientId: string;
    action: string;
    nowMs: number;
    entryId?: string | null;
  }): Promise<ServiceSpend>;
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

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
function checkEntryIds(value: string[] | null | undefined): string[] | null {
  if (value == null) return null;
  if (!Array.isArray(value) || value.length > 1_000) throw new Denied("invalid entry ids");
  const ids = value.map((v) => checkId(v, "entry id"));
  if (new Set(ids).size !== ids.length) throw new Denied("entry ids must not repeat");
  return ids;
}
function checkEnvelopeShape(e: ServiceEnvelope): void {
  checkId(e.clientId, "client id");
  if (
    !Array.isArray(e.actions) ||
    e.actions.some((a) => !AGENT_ACTIONS.has(a) || a === ENROLLMENT_ACTION) ||
    new Set(e.actions).size !== e.actions.length
  )
    throw new Denied("service envelope may contain only agent actions, once each");
  if (!Number.isInteger(e.maxUses) || e.maxUses <= 0 || e.maxUses > 100_000)
    throw new Denied("invalid service envelope use budget");
  if (!Number.isInteger(e.windowMs) || e.windowMs < 60_000)
    throw new Denied("invalid service envelope window");
  checkEntryIds(e.entryIds);
}

/** The created_by marker every agent-delegated envelope row carries. */
export const AGENT_ENVELOPE_CREATED_BY = "agent";
/** Hard caps for agent-created service envelopes, enforced in code. */
export const AGENT_ENVELOPE_MAX_USES = 25;
export const AGENT_ENVELOPE_MAX_WINDOW_MS = 86_400_000;

/**
 * The agent-delegated envelope ceiling: a strict subset of the owner
 * shape, narrowed to the one delegable shape — entry.use alone, a use
 * budget of at most 25, a window of at most 24 h. Anything wider is a
 * Denied here, in the store, whatever the caller asked for; the gateway
 * planner runs the same check before any grant use is spent.
 */
export function checkAgentServiceEnvelope(e: ServiceEnvelope): void {
  checkEnvelopeShape(e);
  if (e.actions.length !== 1 || e.actions[0] !== "entry.use")
    throw new Denied("agent-created service envelope must contain exactly entry.use");
  if (!Number.isInteger(e.maxUses) || e.maxUses < 1 || e.maxUses > AGENT_ENVELOPE_MAX_USES)
    throw new Denied(`agent-created service envelope use budget exceeds the cap of ${AGENT_ENVELOPE_MAX_USES}`);
  if (!Number.isInteger(e.windowMs) || e.windowMs > AGENT_ENVELOPE_MAX_WINDOW_MS)
    throw new Denied("agent-created service envelope window exceeds the cap of 86400000 ms");
}

export function checkServiceCeiling(
  envelope: Pick<ServiceEnvelopeRecord, "actions" | "entryIds" | "revokedAtMs">,
  action: string,
  entryId?: string | null,
): void {
  if (envelope.revokedAtMs != null) throw new Denied("service envelope revoked");
  if (!AGENT_ACTIONS.has(action)) throw new Denied("action is not agent-authorizable");
  if (!envelope.actions.includes(action)) throw new Denied("action outside service envelope");
  if (envelope.entryIds != null && !(entryId && envelope.entryIds.includes(entryId)))
    throw new Denied("entry outside service envelope");
}

interface Backend {
  read(clientId: string): Promise<ServiceEnvelopeRecord | null>;
  upsert(rec: ServiceEnvelopeRecord): Promise<void>;
  revoke(clientId: string, nowMs: number): Promise<boolean>;
  atomicSpend(clientId: string, nowMs: number): Promise<ServiceSpend | null>;
}

const clone = (r: ServiceEnvelopeRecord): ServiceEnvelopeRecord => ({
  ...r,
  actions: [...r.actions],
  entryIds: r.entryIds ? [...r.entryIds] : null,
});

class ServiceEnvelopeStoreBase implements ServiceEnvelopeStore {
  readonly kind: "memory" | "sql";
  private readonly backend: Backend;
  private readonly verifyOwner?: OwnerVerifier;

  constructor(kind: "memory" | "sql", backend: Backend, verifyOwner?: OwnerVerifier) {
    this.kind = kind;
    this.backend = backend;
    this.verifyOwner = verifyOwner;
  }

  async getEnvelope(clientId: string): Promise<ServiceEnvelopeRecord | null> {
    return this.backend.read(checkId(clientId, "client id"));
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

  async putEnvelope(
    owner: OwnerAssertion | null | undefined,
    envelope: ServiceEnvelope,
    nowMs: number,
  ): Promise<ServiceEnvelopeRecord> {
    const o = await this.requireOwner(owner, nowMs);
    checkEnvelopeShape(envelope);
    const existing = await this.backend.read(envelope.clientId);
    const rec: ServiceEnvelopeRecord = {
      clientId: envelope.clientId,
      actions: [...envelope.actions],
      entryIds: checkEntryIds(envelope.entryIds),
      maxUses: envelope.maxUses,
      windowMs: envelope.windowMs,
      // A replacement envelope starts a fresh window with a fresh budget.
      windowStartMs: nowMs,
      uses: 0,
      createdBy: existing?.createdBy ?? o.subject,
      createdAtMs: existing?.createdAtMs ?? nowMs,
      updatedBy: o.subject,
      updatedAtMs: nowMs,
      revokedAtMs: null,
    };
    await this.backend.upsert(rec);
    return clone(rec);
  }

  async revokeEnvelope(
    owner: OwnerAssertion | null | undefined,
    clientId: string,
    nowMs: number,
  ): Promise<boolean> {
    await this.requireOwner(owner, nowMs);
    return this.backend.revoke(checkId(clientId, "client id"), nowMs);
  }

  async putEnvelopeByAgent(envelope: ServiceEnvelope, nowMs: number): Promise<ServiceEnvelopeRecord> {
    checkTime(nowMs, "time");
    checkAgentServiceEnvelope(envelope);
    const existing = await this.backend.read(envelope.clientId);
    if (existing) {
      // Once the owner has touched a row — created it, replaced it
      // (updatedBy becomes the owner subject), or revoked it — the agent
      // path never touches it again. Re-creation after any revocation is
      // owner-only, so an agent can never undo an owner's revoke.
      if (existing.revokedAtMs != null)
        throw new Denied("service envelope was revoked; re-creation is owner-only");
      if (
        existing.createdBy !== AGENT_ENVELOPE_CREATED_BY ||
        existing.updatedBy !== AGENT_ENVELOPE_CREATED_BY
      )
        throw new Denied("service envelope is owner-managed; the agent path cannot replace it");
    }
    const rec: ServiceEnvelopeRecord = {
      clientId: envelope.clientId,
      actions: [...envelope.actions],
      entryIds: checkEntryIds(envelope.entryIds),
      maxUses: envelope.maxUses,
      windowMs: envelope.windowMs,
      // A replacement envelope starts a fresh window with a fresh budget.
      windowStartMs: nowMs,
      uses: 0,
      createdBy: AGENT_ENVELOPE_CREATED_BY,
      createdAtMs: existing?.createdAtMs ?? nowMs,
      updatedBy: AGENT_ENVELOPE_CREATED_BY,
      updatedAtMs: nowMs,
      revokedAtMs: null,
    };
    await this.backend.upsert(rec);
    return clone(rec);
  }

  async revokeEnvelopeByAgent(clientId: string, nowMs: number): Promise<boolean> {
    checkTime(nowMs, "time");
    const id = checkId(clientId, "client id");
    const existing = await this.backend.read(id);
    if (!existing || existing.revokedAtMs != null) return false;
    if (
      existing.createdBy !== AGENT_ENVELOPE_CREATED_BY ||
      existing.updatedBy !== AGENT_ENVELOPE_CREATED_BY
    )
      throw new Denied("service envelope is owner-managed; the agent path cannot revoke it");
    return this.backend.revoke(id, nowMs);
  }

  async authorizeServiceUse(args: {
    clientId: string;
    action: string;
    nowMs: number;
    entryId?: string | null;
  }): Promise<ServiceSpend> {
    checkTime(args.nowMs, "time");
    checkId(args.clientId, "client id");
    if (args.entryId != null) checkId(args.entryId, "entry id");
    const envelope = await this.backend.read(args.clientId);
    if (!envelope) throw new Denied("no service envelope for this client");
    checkServiceCeiling(envelope, args.action, args.entryId ?? null);
    const spent = await this.backend.atomicSpend(args.clientId, args.nowMs);
    if (!spent) throw new Denied("service envelope spend refused (exhausted or revoked)");
    return { ...spent, action: args.action };
  }
}

// ---------------------------------------------------------------------------
// Memory backend
// ---------------------------------------------------------------------------

function memoryBackend(): Backend {
  const rows = new Map<string, ServiceEnvelopeRecord>();
  return {
    async read(clientId) {
      const r = rows.get(clientId);
      return r ? clone(r) : null;
    },
    async upsert(rec) {
      rows.set(rec.clientId, clone(rec));
    },
    async revoke(clientId, nowMs) {
      const r = rows.get(clientId);
      if (!r || r.revokedAtMs != null) return false;
      r.revokedAtMs = nowMs;
      return true;
    },
    // No await in this body: window roll + check + increment are one
    // synchronous step, so parallel callers cannot pass the budget together.
    async atomicSpend(clientId, nowMs) {
      const r = rows.get(clientId);
      if (!r || r.revokedAtMs != null) return null;
      if (nowMs >= r.windowStartMs + r.windowMs) {
        r.windowStartMs += Math.floor((nowMs - r.windowStartMs) / r.windowMs) * r.windowMs;
        r.uses = 0;
      }
      if (r.uses >= r.maxUses) return null;
      r.uses += 1;
      return {
        clientId,
        action: "",
        uses: r.uses,
        maxUses: r.maxUses,
        windowStartMs: r.windowStartMs,
      };
    },
  };
}

export class MemoryServiceEnvelopeStore extends ServiceEnvelopeStoreBase {
  constructor(verifyOwner?: OwnerVerifier) {
    super("memory", memoryBackend(), verifyOwner);
  }
}

// ---------------------------------------------------------------------------
// SQL backend (Postgres / PGlite, migrations/0016_vault_service_consumption.sql)
// ---------------------------------------------------------------------------

type SqlQuery = Pick<Sql, "query">;
type Row = Record<string, unknown>;

function num(v: unknown): number {
  return typeof v === "bigint" ? Number(v) : Number(v);
}
function numOrNull(v: unknown): number | null {
  return v === null || v === undefined ? null : num(v);
}
function jsonIds(v: unknown): string[] {
  const parsed: unknown = typeof v === "string" ? JSON.parse(v) : v;
  return Array.isArray(parsed) ? parsed.map((x) => String(x)) : [];
}
function jsonIdsOrNull(v: unknown): string[] | null {
  return v === null || v === undefined ? null : jsonIds(v);
}

const rowToRecord = (r: Row): ServiceEnvelopeRecord => ({
  clientId: String(r.client_id),
  actions: jsonIds(r.actions),
  entryIds: jsonIdsOrNull(r.entry_ids),
  maxUses: num(r.max_uses),
  windowMs: num(r.window_ms),
  windowStartMs: num(r.window_start),
  uses: num(r.uses),
  createdBy: String(r.created_by),
  createdAtMs: num(r.created_at),
  updatedBy: String(r.updated_by),
  updatedAtMs: num(r.updated_at),
  revokedAtMs: numOrNull(r.revoked_at),
});

function sqlBackend(getSql: () => Promise<SqlQuery>): Backend {
  const q = async (text: string, params: unknown[] = []): Promise<Row[]> =>
    (await getSql()).query<Row>(text, params);
  return {
    async read(clientId) {
      const rows = await q("select * from vault_service_envelopes where client_id = $1", [clientId]);
      return rows[0] ? rowToRecord(rows[0]) : null;
    },
    async upsert(rec) {
      await q(
        `insert into vault_service_envelopes
           (client_id, actions, entry_ids, max_uses, window_ms, window_start,
            uses, created_by, created_at, updated_by, updated_at, revoked_at)
         values ($1, $2::jsonb, $3::jsonb, $4, $5, $6, 0, $7, $8, $9, $10, null)
         on conflict (client_id) do update
           set actions = excluded.actions, entry_ids = excluded.entry_ids,
               max_uses = excluded.max_uses, window_ms = excluded.window_ms,
               window_start = excluded.window_start, uses = 0,
               updated_by = excluded.updated_by, updated_at = excluded.updated_at,
               revoked_at = null`,
        [
          rec.clientId,
          JSON.stringify(rec.actions),
          rec.entryIds === null ? null : JSON.stringify(rec.entryIds),
          rec.maxUses,
          rec.windowMs,
          rec.windowStartMs,
          rec.createdBy,
          rec.createdAtMs,
          rec.updatedBy,
          rec.updatedAtMs,
        ],
      );
    },
    async revoke(clientId, nowMs) {
      const rows = await q(
        `update vault_service_envelopes set revoked_at = $2
          where client_id = $1 and revoked_at is null returning client_id`,
        [clientId, nowMs],
      );
      return rows.length === 1;
    },
    async atomicSpend(clientId, nowMs) {
      // One statement: roll the window if it has fully elapsed, then spend
      // only while the (possibly reset) budget lasts. Zero rows = denied.
      const rows = await q(
        `update vault_service_envelopes e
            set window_start = case
                  when $2::bigint >= e.window_start + e.window_ms
                  then e.window_start + ((($2::bigint - e.window_start) / e.window_ms) * e.window_ms)
                  else e.window_start end,
                uses = case
                  when $2::bigint >= e.window_start + e.window_ms then 1
                  else e.uses + 1 end
          where e.client_id = $1
            and e.revoked_at is null
            and (case
                  when $2::bigint >= e.window_start + e.window_ms then 0
                  else e.uses end) < e.max_uses
         returning e.uses, e.max_uses, e.window_start`,
        [clientId, nowMs],
      );
      const r = rows[0];
      return r
        ? { clientId, action: "", uses: num(r.uses), maxUses: num(r.max_uses), windowStartMs: num(r.window_start) }
        : null;
    },
  };
}

export class SqlServiceEnvelopeStore extends ServiceEnvelopeStoreBase {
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
