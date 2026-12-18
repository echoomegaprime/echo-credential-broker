// library-first: fleet lib_search (PKCE S256, single-use capability store, CORS helper) → no hits (2026-12-06); reuses cards.ts submit path
/**
 * In-chat entry card: the capability layer (docs/IN-CHAT-CARD.md).
 *
 * Invariant: agents may USE credentials, agents may NEVER READ credentials.
 * The secret typed in the in-chat card goes from the widget to
 * POST /api/card/redeem (chat-card-http.ts) and never through the host, the
 * model, a tool argument or a tool result.
 *
 *   open    `entry_card_open` (an app-only MCP tool the WIDGET calls) takes
 *           {card_id, challenge}. `challenge` = base64url(sha256(verifier)) where
 *           the verifier is a random value the widget generated and keeps in
 *           memory only. It returns the card's non-secret fields and, in the tool
 *           result `_meta` ONLY, a single-use capability `cap`. The capability is
 *           stored as a hash, bound to that one card AND to the challenge, and
 *           lives at most 15 minutes (never past the card's own expiry).
 *   redeem  The widget POSTs {card_id, cap, verifier, secret, …} straight to the
 *           vault origin. Redemption needs the capability AND the verifier. The
 *           verifier never appears in any MCP message, so a host or model that
 *           sees the capability (a host that forwards tool-result metadata)
 *           still cannot redeem it. The value is then written by the SAME code
 *           the Telegram card page uses (cards.ts submitCardForChat), which
 *           claims the card atomically — so a card is single use across BOTH
 *           channels and across two open widgets.
 *
 * What the capability can do: complete this one card, once. It cannot read
 * anything, open another card, or call a tool. Failed submissions (bad input,
 * vault unavailable) leave it usable for up to MAX_REDEEM_ATTEMPTS tries.
 */
import { createHash, randomBytes } from "node:crypto";
import type { Sql } from "../../db.ts";
import { log } from "../log.ts";
import { registerSecretForRedaction } from "../redaction.ts";
import { constantTimeEqual } from "./approvals.ts";
import {
  cardBaseUrl,
  CardError,
  cardContext,
  cardDelivery,
  pendingCardView,
  requireCardStorage,
  submitCardForChat,
  type CardsDeps,
  type CardSubmission,
  type CardSubmitFailure,
  type CardView,
} from "./cards.ts";
import type { ClientIdentity } from "./contracts.ts";

// ---------------------------------------------------------------- constants

export const CHAT_CAP_TTL_MS = 15 * 60 * 1000;
export const MAX_REDEEM_ATTEMPTS = 5;
export const REDEEM_PATH = "/api/card/redeem";
/** Key under the tool result `_meta` that carries the capability (never in `content` / `structuredContent`). */
export const CHAT_CARD_META_KEY = "echo-vault/chat-card";
const CARD_ID_PATTERN = /^vc_[0-9a-f]{32}$/;
const B64URL_43 = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;

// ---------------------------------------------------------------- store

export interface CardCapRecord {
  card_id: string;
  /**
   * The OAuth client that requested the card and was the only one allowed to
   * open it. This server has no MCP-session identity (the transport is stateless
   * HTTP), so the client id is the binding. Redeem re-checks that the card still
   * belongs to this client.
   */
  client_id: string;
  /** sha256 hex of the capability. */
  cap_hash: string;
  /** base64url(sha256(verifier)), chosen by the widget. */
  challenge: string;
  opened_at: string;
  expires_at: string;
  attempts: number;
  spent: boolean;
}

export interface CardCapStore {
  /** Insert or REPLACE the capability of a card (a re-open invalidates the older widget). */
  put(rec: CardCapRecord): Promise<void>;
  get(cardId: string): Promise<CardCapRecord | null>;
  /** Count one redeem attempt; returns the new count (0 when there is no row). */
  bump(cardId: string): Promise<number>;
  /** Mark the capability used. */
  spend(cardId: string): Promise<void>;
}

export class MemoryCardCapStore implements CardCapStore {
  private readonly rows = new Map<string, CardCapRecord>();

  async put(rec: CardCapRecord): Promise<void> {
    this.rows.set(rec.card_id, { ...rec });
  }

  async get(cardId: string): Promise<CardCapRecord | null> {
    const r = this.rows.get(cardId);
    return r ? { ...r } : null;
  }

  async bump(cardId: string): Promise<number> {
    const r = this.rows.get(cardId);
    if (!r) return 0;
    r.attempts += 1;
    return r.attempts;
  }

  async spend(cardId: string): Promise<void> {
    const r = this.rows.get(cardId);
    if (r) r.spent = true;
  }

  /** TEST ONLY: every stored row, for leak scans. */
  dumpForTests(): CardCapRecord[] {
    return [...this.rows.values()].map((r) => ({ ...r }));
  }
}

type SqlProvider = () => Promise<Pick<Sql, "query">>;

async function defaultSqlProvider(): Promise<Pick<Sql, "query">> {
  const { getSql } = await import("../../db.ts");
  return getSql();
}

const iso = (v: unknown): string => (v instanceof Date ? v.toISOString() : new Date(String(v)).toISOString());

/** Postgres/PGlite store over `vault_card_caps` (migrations/0014_vault_card_caps.sql). */
export class SqlCardCapStore implements CardCapStore {
  private readonly sql: SqlProvider;

  constructor(sqlProvider: SqlProvider = defaultSqlProvider) {
    this.sql = sqlProvider;
  }

  async put(rec: CardCapRecord): Promise<void> {
    await (await this.sql()).query(
      `insert into vault_card_caps (card_id, client_id, cap_hash, challenge, opened_at, expires_at, attempts, spent)
       values ($1::text, $2::text, $3::text, $4::text, $5::timestamptz, $6::timestamptz, 0, false)
       on conflict (card_id) do update
         set client_id = excluded.client_id, cap_hash = excluded.cap_hash, challenge = excluded.challenge,
             opened_at = excluded.opened_at, expires_at = excluded.expires_at, attempts = 0, spent = false`,
      [rec.card_id, rec.client_id, rec.cap_hash, rec.challenge, rec.opened_at, rec.expires_at],
    );
  }

  async get(cardId: string): Promise<CardCapRecord | null> {
    const rows = await (await this.sql()).query<Record<string, unknown>>(
      "select card_id, client_id, cap_hash, challenge, opened_at, expires_at, attempts, spent from vault_card_caps where card_id = $1::text",
      [cardId],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      card_id: String(r.card_id),
      client_id: String(r.client_id),
      cap_hash: String(r.cap_hash),
      challenge: String(r.challenge),
      opened_at: iso(r.opened_at),
      expires_at: iso(r.expires_at),
      attempts: Number(r.attempts),
      spent: r.spent === true,
    };
  }

  async bump(cardId: string): Promise<number> {
    const rows = await (await this.sql()).query<{ attempts: unknown }>(
      "update vault_card_caps set attempts = attempts + 1 where card_id = $1::text returning attempts",
      [cardId],
    );
    return Number(rows[0]?.attempts ?? 0);
  }

  async spend(cardId: string): Promise<void> {
    await (await this.sql()).query("update vault_card_caps set spent = true where card_id = $1::text", [cardId]);
  }
}

let defaultCaps: CardCapStore | null = null;

export type ChatCardDeps = CardsDeps & { caps?: CardCapStore };

function capStore(deps: ChatCardDeps): CardCapStore {
  return deps.caps ?? (defaultCaps ??= new SqlCardCapStore());
}

// ---------------------------------------------------------------- helpers

const sha256Hex = (v: string): string => createHash("sha256").update(v, "utf8").digest("hex");

/** RFC 7636 S256: base64url(sha256(ascii verifier)), no padding. */
export function s256(verifier: string): string {
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

// ---------------------------------------------------------------- open

export interface ChatCardOpenInput {
  client: ClientIdentity;
  card_id: string;
  /** base64url(sha256(verifier)), 43 characters. */
  challenge: string;
}

export interface ChatCardOpened {
  /** Non-secret card facts for the widget. */
  view: CardView;
  /** The capability. Goes to the widget in the tool result `_meta` only. */
  cap: string;
  redeem_url: string;
  cap_expires_at: string;
}

/**
 * The widget opens a card it was shown. Only the client that requested the card
 * may open it, and only while it is pending and unexpired.
 */
export async function openChatCard(input: ChatCardOpenInput, deps: ChatCardDeps = {}): Promise<ChatCardOpened> {
  const { cards, nowMs, nowIso, env } = cardContext(deps);
  if (cardDelivery(env) === "telegram") {
    throw new CardError("chat_card_disabled", "In-chat cards are turned off (ECHO_VAULT_CARD_DELIVERY=telegram); use the Telegram link");
  }
  const cardId = typeof input.card_id === "string" ? input.card_id : "";
  if (!CARD_ID_PATTERN.test(cardId)) throw new CardError("card_not_found", "No such card");
  if (typeof input.challenge !== "string" || !B64URL_43.test(input.challenge)) {
    throw new CardError("invalid_challenge", "challenge must be base64url(sha256(verifier)), 43 characters");
  }
  const card = await cards.get(cardId);
  // Another client's card is indistinguishable from a missing one.
  if (!card || card.client_id !== input.client.client_id) throw new CardError("card_not_found", "No such card");
  const view = pendingCardView(card, nowMs);
  if (!view) throw new CardError("card_unavailable", "This card is expired or already completed");

  await requireCardStorage(deps);
  const cap = randomBytes(32).toString("base64url");
  // NOT registered for redaction: it must leave this process in exactly one place (the tool result `_meta`).
  const capExpiresMs = Math.min(Date.parse(card.expires_at), nowMs + CHAT_CAP_TTL_MS);
  const capExpires = new Date(capExpiresMs).toISOString();
  await capStore(deps).put({
    card_id: card.id,
    client_id: card.client_id,
    cap_hash: sha256Hex(cap),
    challenge: input.challenge,
    opened_at: nowIso,
    expires_at: capExpires,
    attempts: 0,
    spent: false,
  });
  log.info("vault_chat_card_opened", { card_id: card.id, client_id: card.client_id, cap_expires_at: capExpires });
  return { view, cap, redeem_url: `${cardBaseUrl(env)}${REDEEM_PATH}`, cap_expires_at: capExpires };
}

// ---------------------------------------------------------------- redeem

export interface ChatCardRedeemInput {
  card_id?: unknown;
  cap?: unknown;
  verifier?: unknown;
  secret?: unknown;
  cookies?: unknown;
  account?: unknown;
  purpose?: unknown;
  /** The owner pressed Cancel: expire the card, store nothing. */
  cancel?: unknown;
}

/** The only facts the in-chat path returns about a saved entry. */
export interface ChatCardSavedEntry {
  id: string;
  site: string;
  account: string;
  purpose: string;
  label: string;
  kind: string;
  is_default: boolean;
}

export type ChatCardFailure =
  | "invalid_capability"
  | "capability_expired"
  | "capability_spent"
  | "too_many_attempts"
  | "disabled"
  | CardSubmitFailure;

export type ChatCardRedeemResult =
  | {
      ok: true;
      cancelled?: true;
      /** What exists now: identity and label only. No value-derived field (no fingerprint, hash, length or cookie counts). */
      entry?: ChatCardSavedEntry;
      reentry?: boolean;
      saved_at?: string;
    }
  | { ok: false; code: ChatCardFailure; message: string; detail?: string; retryable: boolean };

const fail = (code: ChatCardFailure, message: string, retryable = false, detail?: string): ChatCardRedeemResult =>
  detail ? { ok: false, code, message, retryable, detail } : { ok: false, code, message, retryable };

/**
 * Complete (or cancel) a card from the in-chat widget. Every refusal before the
 * submission is one fixed code; none says which of cap / verifier / card was wrong.
 */
export async function redeemChatCard(input: ChatCardRedeemInput, deps: ChatCardDeps = {}): Promise<ChatCardRedeemResult> {
  const { cards, nowMs, env } = cardContext(deps);
  if (cardDelivery(env) === "telegram") return fail("disabled", "In-chat cards are turned off.");
  const caps = capStore(deps);
  const cardId = typeof input.card_id === "string" ? input.card_id : "";
  const cap = typeof input.cap === "string" ? input.cap : "";
  const verifier = typeof input.verifier === "string" ? input.verifier : "";
  const shapeOk = CARD_ID_PATTERN.test(cardId) && B64URL_43.test(cap) && VERIFIER_PATTERN.test(verifier);
  const rec = shapeOk ? await caps.get(cardId) : null;
  // Both comparisons always run, so a wrong capability and a wrong verifier cost the same.
  const capOk = rec ? constantTimeEqual(rec.cap_hash, sha256Hex(cap)) : false;
  const verifierOk = rec ? constantTimeEqual(rec.challenge, s256(verifier)) : false;
  if (!rec || !capOk || !verifierOk) {
    log.warn("vault_chat_card_redeem_rejected", { reason: "invalid_capability", card_id: shapeOk ? cardId : "unknown" });
    return fail("invalid_capability", "This in-chat card is not valid. Ask the agent for a new card.");
  }
  // The capability is bound to the client that requested the card; if the card no longer belongs to it, it is void.
  const owner = await cards.get(cardId);
  if (!owner || owner.client_id !== rec.client_id) {
    log.warn("vault_chat_card_redeem_rejected", { reason: "invalid_capability", card_id: cardId });
    return fail("invalid_capability", "This in-chat card is not valid. Ask the agent for a new card.");
  }
  // From here the caller proved it is the widget that opened this card.
  registerSecretForRedaction(cap);
  registerSecretForRedaction(verifier);
  if (rec.spent) return fail("capability_spent", "This card was already used.");
  if (nowMs >= Date.parse(rec.expires_at)) return fail("capability_expired", "This card has expired. Ask the agent for a new card.");
  if ((await caps.bump(cardId)) > MAX_REDEEM_ATTEMPTS) {
    await caps.spend(cardId);
    return fail("too_many_attempts", "Too many attempts. Ask the agent for a new card.");
  }

  if (input.cancel === true) {
    await caps.spend(cardId);
    await cards.expire(cardId).catch(() => undefined);
    log.info("vault_chat_card_cancelled", { card_id: cardId });
    return { ok: true, cancelled: true };
  }

  const submission: CardSubmission = {
    account: typeof input.account === "string" ? input.account : undefined,
    purpose: typeof input.purpose === "string" ? input.purpose : undefined,
    secret: typeof input.secret === "string" ? input.secret : undefined,
    ...(input.cookies !== undefined ? { cookies: input.cookies } : {}),
  };
  const result = await submitCardForChat(cardId, submission, deps);
  if (result.ok) {
    await caps.spend(cardId);
    const e = result.entry;
    return {
      ok: true,
      entry: { id: e.id, site: e.site, account: e.account, purpose: e.purpose, label: e.label, kind: e.kind, is_default: e.is_default },
      reentry: result.reentry,
      saved_at: e.updated_at,
    };
  }
  // A card that is gone for good burns the capability; a validation failure leaves it for a retry.
  const retryable = result.card !== undefined;
  if (!retryable) await caps.spend(cardId);
  return fail(result.code, result.message, retryable, result.detail);
}
