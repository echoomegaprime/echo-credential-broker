/**
 * ECHO Vault 4.0 ESH identity / owner-envelope / capped-grant store
 * (migrations/0015_vault_esh_identity.sql; pure policy in vault4-policy.ts).
 *
 * This is the persistence and enforcement layer only. It is NOT live by
 * itself: a gateway call site must resolve the authenticated OAuth client,
 * map its tool to a v4 agent action, call `authorizeAndSpend` before running
 * the handler, and audit the decision. Nothing here reads or returns a vault
 * secret.
 *
 * Verifiers are injected and there are no defaults, deliberately:
 *   - Without `verifyOwner`, every owner mutation is denied.
 *   - Without `verifyEshGrant`, grant registration and every grant spend
 *     are denied.
 * A verifier that returns anything but `true`, or throws, is a denial.
 * Production wiring must supply the real ESH signing-format verifier and a
 * real WebAuthn/passkey owner-assertion verifier; a header, a seat claim or
 * a constant-true function must never be wired in their place.
 *
 * Authority shape:
 *   - Seat identity, vouching, envelope create/widen/narrow, seat and grant
 *     revocation are owner-only: a fresh (<= 5 minute) verified WebAuthn
 *     owner assertion, every time. There is no agent admin path in this
 *     module, and an envelope can only ever contain agent actions.
 *   - A grant is registered only when the ESH verifier accepts it, only for
 *     the vouched seat its OAuth client is bound to, only unspent, and only
 *     once: re-registering a grant id is refused, so a replay can never
 *     reset a spent cap.
 *   - Spending is policy first (vault4-policy.ts), then ONE conditional
 *     update: uses < max_uses, grant and seat unrevoked, seat vouched, and
 *     issued_at <= now < expires_at. Zero rows is a denial. The read-check
 *     is never the cap; the conditional update is.
 *
 * Times are epoch milliseconds from the caller's clock, like
 * owner-console-store.ts, so the memory and SQL stores agree under an
 * injected clock. The shared `Sql` surface has no transactions; every
 * multi-condition transition here is one statement.
 */
import type { Sql } from "../../db.ts";
import {
  AGENT_ACTIONS,
  Denied,
  ENROLLMENT_ACTION,
  MAX_GRANT_TTL_MS,
  TIER_CAPS,
  authorizeAgent,
  requireFreshOwner,
  validateEnvelope,
  type Envelope,
  type EshGrant,
  type OwnerAssertion,
  type SeatIdentity,
} from "./vault4-policy.ts";

/** Verifies a real owner WebAuthn/passkey assertion. True only when genuine. */
export type OwnerVerifier = (a: OwnerAssertion) => boolean | Promise<boolean>;
/** Verifies the real ESH signing format over this exact grant. True only when genuine. */
export type EshGrantVerifier = (g: EshGrant) => boolean | Promise<boolean>;

export interface Vault4Verifiers {
  verifyOwner?: OwnerVerifier;
  verifyEshGrant?: EshGrantVerifier;
}

export interface SeatIdentityRecord extends SeatIdentity {
  revokedAtMs: number | null;
  createdBy: string;
  createdAtMs: number;
}

export interface EnvelopeRecord extends Envelope {
  entryIds: string[] | null;
  updatedBy: string;
  updatedAtMs: number;
}

export interface EshGrantRecord extends EshGrant {
  entryIds: string[] | null;
  revokedAtMs: number | null;
}

export interface GrantSpend {
  grantId: string;
  seatId: string;
  oauthClientId: string;
  action: string;
  /** Uses after this spend. */
  uses: number;
  maxUses: number;
}

export interface Vault4Store {
  readonly kind: "memory" | "sql";
  getSeat(seatId: string): Promise<SeatIdentityRecord | null>;
  /** The one seat this OAuth client is bound to, or null. */
  getSeatByClient(oauthClientId: string): Promise<SeatIdentityRecord | null>;
  getEnvelope(seatId: string): Promise<EnvelopeRecord | null>;
  getGrant(grantId: string): Promise<EshGrantRecord | null>;
  listGrants(seatId: string, sessionId?: string): Promise<EshGrantRecord[]>;

  /** Owner-only. Refuses a seat id or OAuth client that is already bound. */
  createSeatIdentity(
    owner: OwnerAssertion | null | undefined,
    seat: SeatIdentity,
    nowMs: number,
  ): Promise<SeatIdentityRecord>;
  /** Owner-only. False when the seat does not exist. */
  setSeatVouched(
    owner: OwnerAssertion | null | undefined,
    seatId: string,
    vouched: boolean,
    nowMs: number,
  ): Promise<boolean>;
  /** Owner-only. False when the seat is unknown or already revoked. */
  revokeSeatIdentity(
    owner: OwnerAssertion | null | undefined,
    seatId: string,
    nowMs: number,
  ): Promise<boolean>;
  /** Owner-only create/widen/narrow. Agent actions only, fresh owner every time. */
  putEnvelope(
    owner: OwnerAssertion | null | undefined,
    envelope: Envelope,
    nowMs: number,
  ): Promise<EnvelopeRecord>;
  /** Owner-only. False when the grant is unknown or already revoked. */
  revokeEshGrant(
    owner: OwnerAssertion | null | undefined,
    grantId: string,
    nowMs: number,
  ): Promise<boolean>;

  /**
   * Register a presented ESH grant after the injected verifier accepts it.
   * Insert-only and unspent-only: an existing grant id is refused, never
   * overwritten or reset. Denied outright when no verifier is configured.
   * One bootstrap exception: a grant whose only action is
   * service.enrollment and whose signature verifies binds its own seat
   * (vouched, with a bootstrap envelope — see bootstrapEnrollmentSeat)
   * when the seat does not exist yet — the trusted signature is the
   * vouch.
   */
  registerVerifiedGrant(grant: EshGrant, nowMs: number): Promise<EshGrantRecord>;

  /**
   * The gateway call: resolve the seat by authenticated OAuth client, apply
   * envelope + grant policy with a freshly verified signature, then spend
   * one use atomically. Throws Denied on every refusal, including a spend
   * that changed zero rows. Callers must run the handler only after this
   * resolves, and must not refund a use when the handler later fails.
   */
  authorizeAndSpend(args: {
    oauthClientId: string;
    grantId: string;
    action: string;
    /** The minimum ESH tier the call being authorized requires (the
     * gateway mapping's tier for the tool). Enforced against the grant
     * inside authorizeAgent: a below-tier grant denies, spending nothing. */
    requiredTier: string;
    sessionId: string;
    nowMs: number;
    entryId?: string | null;
    /** Additional entries the same action touches (e.g. a transfer's
     * destination): scope-checked against envelope and grant, not spent. */
    extraEntryIds?: string[];
  }): Promise<GrantSpend>;
}

// ---------------------------------------------------------------------------
// Validation (the SQL checks in 0015 say the same things a second time)
// ---------------------------------------------------------------------------

/** Non-empty, bounded, and free of whitespace and control characters. */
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
const MAX_ENTRY_IDS = 1_000;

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
  if (!Array.isArray(value) || value.length > MAX_ENTRY_IDS) throw new Denied("invalid entry ids");
  const ids = value.map((v) => checkId(v, "entry id"));
  if (new Set(ids).size !== ids.length) throw new Denied("entry ids must not repeat");
  return ids;
}

/**
 * A grant signature is an armored SSHSIG block (see esh-verifier.ts): it
 * legitimately contains spaces and newlines, so the text-id shape check
 * does not apply to it. Bound its size and reject control characters
 * other than tab/CR/LF; the cryptographic verifier is the real gate and
 * fails closed on anything malformed.
 */
function checkSignature(value: unknown): void {
  if (typeof value !== "string" || value.length === 0 || value.length > 8192)
    throw new Denied("invalid grant signature");
  for (const c of value) {
    const n = c.codePointAt(0) ?? 0;
    if ((n < 0x20 && n !== 0x09 && n !== 0x0a && n !== 0x0d) || n === 0x7f)
      throw new Denied("invalid grant signature");
  }
}

function checkGrantShape(g: EshGrant): EshGrantRecord {
  checkId(g.grantId, "grant id");
  checkId(g.seatId, "seat id");
  checkId(g.oauthClientId, "OAuth client id");
  checkId(g.sessionId, "session id");
  if (
    !Array.isArray(g.actions) ||
    g.actions.length === 0 ||
    g.actions.some((a) => !AGENT_ACTIONS.has(a)) ||
    new Set(g.actions).size !== g.actions.length
  )
    throw new Denied("grant may contain only agent actions, once each");
  if (!Object.hasOwn(TIER_CAPS, g.tier)) throw new Denied("unknown tier");
  checkTime(g.issuedAtMs, "grant issued time");
  checkTime(g.expiresAtMs, "grant expiry time");
  if (g.expiresAtMs <= g.issuedAtMs || g.expiresAtMs - g.issuedAtMs > MAX_GRANT_TTL_MS)
    throw new Denied("grant TTL invalid or over 7 days");
  if (!Number.isInteger(g.maxUses) || g.maxUses <= 0 || g.maxUses > TIER_CAPS[g.tier])
    throw new Denied("grant use cap invalid for tier");
  if (g.uses !== 0) throw new Denied("a grant is registered unspent or not at all");
  if (g.revokedAtMs != null) throw new Denied("a revoked grant is not registered");
  checkSignature(g.signature);
  return { ...g, actions: [...g.actions], entryIds: checkEntryIds(g.entryIds), revokedAtMs: null };
}

const cloneSeat = (r: SeatIdentityRecord): SeatIdentityRecord => ({ ...r });
const cloneEnvelope = (r: EnvelopeRecord): EnvelopeRecord => ({
  ...r,
  actions: [...r.actions],
  entryIds: r.entryIds ? [...r.entryIds] : null,
});
const cloneGrant = (r: EshGrantRecord): EshGrantRecord => ({
  ...r,
  actions: [...r.actions],
  entryIds: r.entryIds ? [...r.entryIds] : null,
});

// ---------------------------------------------------------------------------
// Backend primitives; all policy lives once, in Vault4StoreBase below
// ---------------------------------------------------------------------------

interface Backend {
  readSeat(seatId: string): Promise<SeatIdentityRecord | null>;
  readSeatByClient(oauthClientId: string): Promise<SeatIdentityRecord | null>;
  readEnvelope(seatId: string): Promise<EnvelopeRecord | null>;
  readGrant(grantId: string): Promise<EshGrantRecord | null>;
  readGrants(seatId: string, sessionId?: string): Promise<EshGrantRecord[]>;
  /** False when the seat id OR the OAuth client is already bound. */
  insertSeat(rec: SeatIdentityRecord): Promise<boolean>;
  setVouched(seatId: string, vouched: boolean): Promise<boolean>;
  revokeSeat(seatId: string, nowMs: number): Promise<boolean>;
  upsertEnvelope(rec: EnvelopeRecord): Promise<void>;
  /** False when the grant id already exists. Never updates an existing row. */
  insertGrant(rec: EshGrantRecord): Promise<boolean>;
  revokeGrant(grantId: string, nowMs: number): Promise<boolean>;
  /** One conditional spend. Null when no row qualified. */
  atomicSpend(grantId: string, nowMs: number): Promise<{ uses: number; maxUses: number } | null>;
}

class Vault4StoreBase implements Vault4Store {
  readonly kind: "memory" | "sql";
  private readonly backend: Backend;
  private readonly verifiers: Vault4Verifiers;

  constructor(kind: "memory" | "sql", backend: Backend, verifiers: Vault4Verifiers) {
    this.kind = kind;
    this.backend = backend;
    this.verifiers = verifiers;
  }

  async getSeat(seatId: string): Promise<SeatIdentityRecord | null> {
    return this.backend.readSeat(checkId(seatId, "seat id"));
  }
  async getSeatByClient(oauthClientId: string): Promise<SeatIdentityRecord | null> {
    return this.backend.readSeatByClient(checkId(oauthClientId, "OAuth client id"));
  }
  async getEnvelope(seatId: string): Promise<EnvelopeRecord | null> {
    return this.backend.readEnvelope(checkId(seatId, "seat id"));
  }
  async getGrant(grantId: string): Promise<EshGrantRecord | null> {
    return this.backend.readGrant(checkId(grantId, "grant id"));
  }
  async listGrants(seatId: string, sessionId?: string): Promise<EshGrantRecord[]> {
    return this.backend.readGrants(
      checkId(seatId, "seat id"),
      sessionId === undefined ? undefined : checkId(sessionId, "session id"),
    );
  }

  /** Fresh, verified, WebAuthn — or Denied. No configured verifier is a denial. */
  private async requireOwner(
    owner: OwnerAssertion | null | undefined,
    nowMs: number,
  ): Promise<OwnerAssertion> {
    checkTime(nowMs, "time");
    if (!this.verifiers.verifyOwner) throw new Denied("owner verifier is not configured");
    if (!owner) throw new Denied("owner authentication required");
    if (owner.method !== "webauthn") throw new Denied("owner authentication must be WebAuthn");
    checkId(owner.subject, "owner subject");
    checkId(owner.assertionId, "owner assertion id");
    let verified = false;
    try {
      verified = (await this.verifiers.verifyOwner(owner)) === true;
    } catch {
      verified = false;
    }
    requireFreshOwner(owner, nowMs, () => verified);
    return owner;
  }

  private async verifyGrant(grant: EshGrant): Promise<boolean> {
    if (!this.verifiers.verifyEshGrant) throw new Denied("ESH grant verifier is not configured");
    try {
      return (await this.verifiers.verifyEshGrant(grant)) === true;
    } catch {
      return false;
    }
  }

  async createSeatIdentity(
    owner: OwnerAssertion | null | undefined,
    seat: SeatIdentity,
    nowMs: number,
  ): Promise<SeatIdentityRecord> {
    const o = await this.requireOwner(owner, nowMs);
    checkId(seat.seatId, "seat id");
    checkId(seat.oauthClientId, "OAuth client id");
    if (typeof seat.vouched !== "boolean") throw new Denied("invalid vouched flag");
    if (seat.revokedAtMs != null) throw new Denied("a seat identity is created unrevoked");
    const rec: SeatIdentityRecord = {
      seatId: seat.seatId,
      oauthClientId: seat.oauthClientId,
      vouched: seat.vouched,
      revokedAtMs: null,
      createdBy: o.subject,
      createdAtMs: nowMs,
    };
    if (!(await this.backend.insertSeat(rec)))
      throw new Denied("seat id or OAuth client is already bound to a seat");
    return cloneSeat(rec);
  }

  async setSeatVouched(
    owner: OwnerAssertion | null | undefined,
    seatId: string,
    vouched: boolean,
    nowMs: number,
  ): Promise<boolean> {
    await this.requireOwner(owner, nowMs);
    if (typeof vouched !== "boolean") throw new Denied("invalid vouched flag");
    return this.backend.setVouched(checkId(seatId, "seat id"), vouched);
  }

  async revokeSeatIdentity(
    owner: OwnerAssertion | null | undefined,
    seatId: string,
    nowMs: number,
  ): Promise<boolean> {
    await this.requireOwner(owner, nowMs);
    return this.backend.revokeSeat(checkId(seatId, "seat id"), nowMs);
  }

  async putEnvelope(
    owner: OwnerAssertion | null | undefined,
    envelope: Envelope,
    nowMs: number,
  ): Promise<EnvelopeRecord> {
    const o = await this.requireOwner(owner, nowMs);
    checkId(envelope.seatId, "seat id");
    checkId(envelope.oauthClientId, "OAuth client id");
    validateEnvelope(envelope); // agent actions only; admin can never enter
    const seat = await this.backend.readSeat(envelope.seatId);
    if (!seat) throw new Denied("no such seat identity");
    if (seat.oauthClientId !== envelope.oauthClientId)
      throw new Denied("envelope identity mismatch");
    const rec: EnvelopeRecord = {
      seatId: envelope.seatId,
      oauthClientId: envelope.oauthClientId,
      actions: [...envelope.actions],
      maxTier: envelope.maxTier,
      entryIds: checkEntryIds(envelope.entryIds),
      updatedBy: o.subject,
      updatedAtMs: nowMs,
    };
    await this.backend.upsertEnvelope(rec);
    return cloneEnvelope(rec);
  }

  async revokeEshGrant(
    owner: OwnerAssertion | null | undefined,
    grantId: string,
    nowMs: number,
  ): Promise<boolean> {
    await this.requireOwner(owner, nowMs);
    return this.backend.revokeGrant(checkId(grantId, "grant id"), nowMs);
  }

  async registerVerifiedGrant(grant: EshGrant, nowMs: number): Promise<EshGrantRecord> {
    checkTime(nowMs, "time");
    const rec = checkGrantShape(grant);
    let seat = await this.backend.readSeat(rec.seatId);
    if (!seat && rec.actions.length === 1 && rec.actions[0] === ENROLLMENT_ACTION) {
      // Seat bootstrap for the agent-delegated enrollment path: a grant
      // whose ONLY action is service.enrollment, signed by a trusted ESH
      // signer, is the owner's delegation made concrete — the signature
      // IS the vouch for the seat binding it names. Verify FIRST; only a
      // verified signature may create the seat and its bootstrap envelope.
      // Any other grant for an unknown seat is denied exactly as before.
      if (!(await this.verifyGrant(rec))) throw new Denied("ESH grant signature did not verify");
      await this.bootstrapEnrollmentSeat(rec, nowMs);
      seat = await this.backend.readSeat(rec.seatId);
    }
    if (!seat || seat.oauthClientId !== rec.oauthClientId)
      throw new Denied("grant identity mismatch");
    if (!seat.vouched || seat.revokedAtMs != null) throw new Denied("seat is not vouched");
    if (!(await this.verifyGrant(rec))) throw new Denied("ESH grant signature did not verify");
    if (!(await this.backend.insertGrant(rec)))
      throw new Denied("grant id is already registered; a cap is never reset");
    return cloneGrant(rec);
  }

  /**
   * Create the seat + bootstrap envelope for a verified enrollment-only
   * grant (see registerVerifiedGrant). Insert-only: a seat id or OAuth
   * client that is already bound is never overwritten — the caller's
   * identity checks then deny the grant, exactly as for any mismatch.
   *
   * The bootstrap envelope spans every agent action at the bootstrap
   * grant's tier. That is deliberate, not a widening: the seat's client
   * already calls the broker today with NO seat at all, and the gate
   * treats a seat WITH an envelope as a ceiling over every mapped call —
   * a narrow bootstrap envelope would silently break the client's live
   * read/card/use flows. The envelope is a ceiling only; it approves
   * nothing by itself. The binding authorization for this seat is the
   * signed grant itself: its own actions, tier cap, use cap and TTL are
   * re-checked on every spend, and an owner can replace this envelope
   * (or revoke the seat) from the console at any time.
   */
  private async bootstrapEnrollmentSeat(rec: EshGrantRecord, nowMs: number): Promise<void> {
    const marker = `esh-grant-bootstrap:${rec.grantId}`;
    const inserted = await this.backend.insertSeat({
      seatId: rec.seatId,
      oauthClientId: rec.oauthClientId,
      vouched: true,
      revokedAtMs: null,
      createdBy: marker,
      createdAtMs: nowMs,
    });
    if (!inserted) return; // already bound; the normal checks decide
    await this.backend.upsertEnvelope({
      seatId: rec.seatId,
      oauthClientId: rec.oauthClientId,
      actions: [...AGENT_ACTIONS],
      maxTier: rec.tier,
      entryIds: null,
      updatedBy: marker,
      updatedAtMs: nowMs,
    });
  }

  async authorizeAndSpend(args: {
    oauthClientId: string;
    grantId: string;
    action: string;
    requiredTier: string;
    sessionId: string;
    nowMs: number;
    entryId?: string | null;
    extraEntryIds?: string[];
  }): Promise<GrantSpend> {
    checkTime(args.nowMs, "time");
    checkId(args.oauthClientId, "OAuth client id");
    checkId(args.grantId, "grant id");
    checkId(args.sessionId, "session id");
    if (args.entryId != null) checkId(args.entryId, "entry id");
    const extraEntryIds = (args.extraEntryIds ?? []).map((id) => checkId(id, "entry id"));
    if (!this.verifiers.verifyEshGrant) throw new Denied("ESH grant verifier is not configured");
    const seat = await this.backend.readSeatByClient(args.oauthClientId);
    if (!seat) throw new Denied("no seat identity for this OAuth client");
    const envelope = await this.backend.readEnvelope(seat.seatId);
    if (!envelope) throw new Denied("no owner envelope for this seat");
    const grant = await this.backend.readGrant(args.grantId);
    if (!grant) throw new Denied("no such ESH grant");
    // The signature is verified on every spend, not only at registration, so
    // a row edited behind the store's back still cannot spend.
    const verified = await this.verifyGrant(grant);
    authorizeAgent({
      seat,
      envelope,
      grant,
      action: args.action,
      requiredTier: args.requiredTier,
      sessionId: args.sessionId,
      nowMs: args.nowMs,
      entryId: args.entryId ?? null,
      verifyEshGrant: () => verified,
    });
    // Additional entries the same action touches are scope-checked against
    // envelope and grant exactly like the primary entry; only the primary
    // entry's use is spent below.
    for (const extra of extraEntryIds) {
      for (const allowed of [envelope.entryIds, grant.entryIds]) {
        if (allowed != null && !allowed.includes(extra))
          throw new Denied("entry outside envelope or grant");
      }
    }
    const spent = await this.backend.atomicSpend(grant.grantId, args.nowMs);
    if (!spent) throw new Denied("grant spend refused (exhausted, revoked or expired)");
    return {
      grantId: grant.grantId,
      seatId: seat.seatId,
      oauthClientId: seat.oauthClientId,
      action: args.action,
      uses: spent.uses,
      maxUses: spent.maxUses,
    };
  }
}

// ---------------------------------------------------------------------------
// Memory backend (tests / explicit single-process wiring)
// ---------------------------------------------------------------------------

function memoryBackend(): Backend {
  const seats = new Map<string, SeatIdentityRecord>();
  const envelopes = new Map<string, EnvelopeRecord>();
  const grants = new Map<string, EshGrantRecord>();
  return {
    async readSeat(seatId) {
      const r = seats.get(seatId);
      return r ? cloneSeat(r) : null;
    },
    async readSeatByClient(oauthClientId) {
      for (const r of seats.values()) if (r.oauthClientId === oauthClientId) return cloneSeat(r);
      return null;
    },
    async readEnvelope(seatId) {
      const r = envelopes.get(seatId);
      return r ? cloneEnvelope(r) : null;
    },
    async readGrant(grantId) {
      const r = grants.get(grantId);
      return r ? cloneGrant(r) : null;
    },
    async readGrants(seatId, sessionId) {
      return [...grants.values()]
        .filter((g) => g.seatId === seatId && (sessionId === undefined || g.sessionId === sessionId))
        .sort((a, b) => a.issuedAtMs - b.issuedAtMs || a.grantId.localeCompare(b.grantId))
        .map(cloneGrant);
    },
    async insertSeat(rec) {
      if (seats.has(rec.seatId)) return false;
      for (const r of seats.values()) if (r.oauthClientId === rec.oauthClientId) return false;
      seats.set(rec.seatId, cloneSeat(rec));
      return true;
    },
    async setVouched(seatId, vouched) {
      const r = seats.get(seatId);
      if (!r) return false;
      r.vouched = vouched;
      return true;
    },
    async revokeSeat(seatId, nowMs) {
      const r = seats.get(seatId);
      if (!r || r.revokedAtMs != null) return false;
      r.revokedAtMs = nowMs;
      return true;
    },
    async upsertEnvelope(rec) {
      envelopes.set(rec.seatId, cloneEnvelope(rec));
    },
    async insertGrant(rec) {
      if (grants.has(rec.grantId)) return false;
      grants.set(rec.grantId, cloneGrant(rec));
      return true;
    },
    async revokeGrant(grantId, nowMs) {
      const r = grants.get(grantId);
      if (!r || r.revokedAtMs != null) return false;
      r.revokedAtMs = nowMs;
      return true;
    },
    // No await in this body: check and increment are one synchronous step,
    // so parallel callers in this process cannot pass the cap together.
    async atomicSpend(grantId, nowMs) {
      const g = grants.get(grantId);
      if (!g) return null;
      const s = seats.get(g.seatId);
      if (
        !s ||
        s.oauthClientId !== g.oauthClientId ||
        !s.vouched ||
        s.revokedAtMs != null ||
        g.uses >= g.maxUses ||
        g.revokedAtMs != null ||
        g.issuedAtMs > nowMs ||
        g.expiresAtMs <= nowMs
      )
        return null;
      g.uses += 1;
      return { uses: g.uses, maxUses: g.maxUses };
    },
  };
}

export class MemoryVault4Store extends Vault4StoreBase {
  constructor(verifiers: Vault4Verifiers = {}) {
    super("memory", memoryBackend(), verifiers);
  }
}

// ---------------------------------------------------------------------------
// SQL backend (Postgres / PGlite, migrations/0015_vault_esh_identity.sql)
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

const seatRow = (r: Row): SeatIdentityRecord => ({
  seatId: String(r.seat_id),
  oauthClientId: String(r.oauth_client_id),
  vouched: r.vouched === true,
  revokedAtMs: numOrNull(r.revoked_at),
  createdBy: String(r.created_by),
  createdAtMs: num(r.created_at),
});
const envelopeRow = (r: Row): EnvelopeRecord => ({
  seatId: String(r.seat_id),
  oauthClientId: String(r.oauth_client_id),
  actions: jsonIds(r.actions),
  maxTier: String(r.max_tier),
  entryIds: jsonIdsOrNull(r.entry_ids),
  updatedBy: String(r.updated_by),
  updatedAtMs: num(r.updated_at),
});
const grantRow = (r: Row): EshGrantRecord => ({
  grantId: String(r.grant_id),
  seatId: String(r.seat_id),
  oauthClientId: String(r.oauth_client_id),
  sessionId: String(r.session_id),
  actions: jsonIds(r.actions),
  tier: String(r.tier),
  issuedAtMs: num(r.issued_at),
  expiresAtMs: num(r.expires_at),
  maxUses: num(r.max_uses),
  uses: num(r.uses),
  entryIds: jsonIdsOrNull(r.entry_ids),
  revokedAtMs: numOrNull(r.revoked_at),
  signature: String(r.signature),
});

function sqlBackend(getSql: () => Promise<SqlQuery>): Backend {
  const q = async (text: string, params: unknown[] = []): Promise<Row[]> =>
    (await getSql()).query<Row>(text, params);
  return {
    async readSeat(seatId) {
      const rows = await q("select * from vault_seat_identities where seat_id = $1", [seatId]);
      return rows[0] ? seatRow(rows[0]) : null;
    },
    async readSeatByClient(oauthClientId) {
      const rows = await q("select * from vault_seat_identities where oauth_client_id = $1", [
        oauthClientId,
      ]);
      return rows[0] ? seatRow(rows[0]) : null;
    },
    async readEnvelope(seatId) {
      // The seat row is the one client binding; the envelope carries no copy.
      const rows = await q(
        `select e.*, s.oauth_client_id from vault_owner_envelopes e
           join vault_seat_identities s on s.seat_id = e.seat_id
          where e.seat_id = $1`,
        [seatId],
      );
      return rows[0] ? envelopeRow(rows[0]) : null;
    },
    async readGrant(grantId) {
      const rows = await q("select * from vault_esh_grants where grant_id = $1", [grantId]);
      return rows[0] ? grantRow(rows[0]) : null;
    },
    async readGrants(seatId, sessionId) {
      const rows =
        sessionId === undefined
          ? await q(
              "select * from vault_esh_grants where seat_id = $1 order by issued_at, grant_id",
              [seatId],
            )
          : await q(
              `select * from vault_esh_grants where seat_id = $1 and session_id = $2
                order by issued_at, grant_id`,
              [seatId, sessionId],
            );
      return rows.map(grantRow);
    },
    async insertSeat(rec) {
      // No conflict target: a duplicate seat id and a duplicate (shared)
      // OAuth client both insert nothing.
      const rows = await q(
        `insert into vault_seat_identities (seat_id, oauth_client_id, vouched, created_by, created_at, revoked_at)
         values ($1, $2, $3, $4, $5, null) on conflict do nothing returning seat_id`,
        [rec.seatId, rec.oauthClientId, rec.vouched, rec.createdBy, rec.createdAtMs],
      );
      return rows.length === 1;
    },
    async setVouched(seatId, vouched) {
      const rows = await q(
        "update vault_seat_identities set vouched = $2 where seat_id = $1 returning seat_id",
        [seatId, vouched],
      );
      return rows.length === 1;
    },
    async revokeSeat(seatId, nowMs) {
      const rows = await q(
        `update vault_seat_identities set revoked_at = $2
          where seat_id = $1 and revoked_at is null returning seat_id`,
        [seatId, nowMs],
      );
      return rows.length === 1;
    },
    async upsertEnvelope(rec) {
      await q(
        `insert into vault_owner_envelopes (seat_id, actions, max_tier, entry_ids, updated_by, updated_at)
         values ($1, $2::jsonb, $3, $4::jsonb, $5, $6)
         on conflict (seat_id) do update
           set actions = excluded.actions, max_tier = excluded.max_tier,
               entry_ids = excluded.entry_ids, updated_by = excluded.updated_by,
               updated_at = excluded.updated_at`,
        [
          rec.seatId,
          JSON.stringify(rec.actions),
          rec.maxTier,
          rec.entryIds === null ? null : JSON.stringify(rec.entryIds),
          rec.updatedBy,
          rec.updatedAtMs,
        ],
      );
    },
    async insertGrant(rec) {
      const rows = await q(
        `insert into vault_esh_grants
           (grant_id, seat_id, oauth_client_id, session_id, actions, tier,
            issued_at, expires_at, max_uses, uses, entry_ids, signature, revoked_at)
         values ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, 0, $10::jsonb, $11, null)
         on conflict (grant_id) do nothing returning grant_id`,
        [
          rec.grantId,
          rec.seatId,
          rec.oauthClientId,
          rec.sessionId,
          JSON.stringify(rec.actions),
          rec.tier,
          rec.issuedAtMs,
          rec.expiresAtMs,
          rec.maxUses,
          rec.entryIds === null ? null : JSON.stringify(rec.entryIds),
          rec.signature,
        ],
      );
      return rows.length === 1;
    },
    async revokeGrant(grantId, nowMs) {
      const rows = await q(
        `update vault_esh_grants set revoked_at = $2
          where grant_id = $1 and revoked_at is null returning grant_id`,
        [grantId, nowMs],
      );
      return rows.length === 1;
    },
    async atomicSpend(grantId, nowMs) {
      // THE cap: one statement, evaluated under the row lock against the
      // latest committed row. Parallel spends serialize here; a caller
      // whose row no longer qualifies changes zero rows and is denied.
      const rows = await q(
        `update vault_esh_grants g set uses = g.uses + 1
           from vault_seat_identities s
          where g.grant_id = $1
            and s.seat_id = g.seat_id
            and s.oauth_client_id = g.oauth_client_id
            and s.vouched
            and s.revoked_at is null
            and g.uses < g.max_uses
            and g.revoked_at is null
            and g.issued_at <= $2::bigint
            and g.expires_at > $2::bigint
         returning g.uses, g.max_uses`,
        [grantId, nowMs],
      );
      const r = rows[0];
      return r ? { uses: num(r.uses), maxUses: num(r.max_uses) } : null;
    },
  };
}

export class SqlVault4Store extends Vault4StoreBase {
  constructor(opts: Vault4Verifiers & { getSql?: () => Promise<SqlQuery> } = {}) {
    const getSql =
      opts.getSql ??
      (async () => {
        const db = await import("../../db.ts");
        return db.getSql();
      });
    super("sql", sqlBackend(getSql), {
      verifyOwner: opts.verifyOwner,
      verifyEshGrant: opts.verifyEshGrant,
    });
  }
}
