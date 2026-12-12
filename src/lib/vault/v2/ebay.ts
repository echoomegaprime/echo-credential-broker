/**
 * eBay provider core — broker-side OAuth + allowlisted API calls.
 *
 * Invariant (same as every vault provider): agents may USE credentials,
 * never READ them. This module mints/refreshes eBay access tokens
 * server-side, injects Authorization itself, calls eBay itself, and
 * returns only status + redacted body. No code, token, Cert ID or refresh
 * token is ever returned, logged, or placed in an error message; every
 * secret it touches is registered for process-wide redaction first.
 *
 * Records are per environment, one vault ref per field:
 *   vault://ebay/{sandbox|production}_{app_id|cert_id|dev_id|runame|refresh_token}
 * App/Cert/Dev/RuName are entered by the owner only; the refresh token is
 * written by handleEbayCallback after the owner's eBay consent. Dev ID is
 * stored for completeness — the REST OAuth flow does not send it.
 *
 * Gates, in order, all fail-closed:
 *   1. ECHO_VAULT_EBAY_ENABLED === "1"            (default OFF)
 *   2. production also needs ECHO_VAULT_EBAY_PRODUCTION_ENABLED === "1"
 *      (kill switch; sandbox is the default path)
 *   3. ebay-policy.ts exact method+path allowlist, host pinned by env.
 *      The generic proxy can never reach eBay: PROVIDER_POLICIES.ebay
 *      .methods is empty, and the token endpoint is callable only from
 *      inside this module, never via a caller-supplied path.
 * Caller scopes / approval tiers / audit ledger rows are the gateway
 * lane's job, not this module's.
 *
 * Tokens: user token (refresh_token grant, sell scopes) for Sell APIs;
 * app token (client_credentials, base api_scope) for Browse/Taxonomy,
 * which need no seller consent. Cached in memory only, dropped 2 minutes
 * before expiry (clock-skew margin). A 401 triggers ONE re-mint + retry
 * for GET only — deliberately more conservative than "idempotent":
 * PUT/DELETE/POST are never replayed, so a publish can never double-fire
 * on an ambiguous auth failure. Redirects are denied, request/response
 * sizes and timeout come from PROVIDER_POLICIES.ebay.
 *
 * OWED — server-side caps mirror, NOT implemented here and not faked:
 * daily/write counters, verifying offer price by GET before publish,
 * deriving price-change % from current+original, comics category-tree
 * verification via Taxonomy, idempotency keys per SKU/offer, and buyer-PII
 * redaction on fulfillment responses (secret redaction DOES apply).
 * Until those land, the local caps.json remains caller-editable; the
 * gates above (kill switches, environment pin, allowlist) are the only
 * server-side caps this module enforces.
 */
import { createHash, randomBytes } from "node:crypto";
import type { Sql } from "../../db.ts";
import {
  buildEbayUrl,
  EBAY_HOSTS,
  EBAY_SELL_SCOPES,
  type EbayEnvironment,
} from "../ebay-policy.ts";
import { PROVIDER_POLICIES } from "../policy.ts";
import {
  redactString,
  redactValue,
  registerSecretForRedaction,
} from "../redaction.ts";
import type { CredentialStore } from "../store.ts";

export type { EbayEnvironment };

export const EBAY_CALLBACK_PATH = "/api/ebay/oauth/callback";

const EBAY_AUTH_HOSTS: Record<EbayEnvironment, string> = {
  sandbox: "auth.sandbox.ebay.com",
  production: "auth.ebay.com",
};
/** Base scope eBay requires for client-credentials (app) tokens. */
const EBAY_APP_SCOPE = "https://api.ebay.com/oauth/api_scope";
const STATE_TTL_MS = 10 * 60 * 1000;
const TOKEN_SKEW_MS = 2 * 60 * 1000;

export type EbayField = "app_id" | "cert_id" | "dev_id" | "runame" | "refresh_token";

export function ebayRef(environment: EbayEnvironment, field: EbayField): string {
  return `vault://ebay/${environment}_${field}`;
}

export class EbayError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = "EbayError";
    this.code = code;
  }
}

/* ------------------------------------------------------------------ state */

export interface EbayStateRecord {
  /** sha256 hex of the raw state — the raw value is never stored. */
  state_hash: string;
  environment: EbayEnvironment;
  client_id: string;
  created_at: number;
  expires_at: number;
}

export interface EbayStateStore {
  create(rec: EbayStateRecord): Promise<void>;
  /**
   * Atomically consume one state: returns the record only for the FIRST
   * caller presenting it before expiry; replay, race, expiry and unknown
   * states all return null.
   */
  consume(stateHash: string, nowMs: number): Promise<EbayStateRecord | null>;
}

export class MemoryEbayStateStore implements EbayStateStore {
  records = new Map<string, EbayStateRecord & { consumed_at: number | null }>();

  async create(rec: EbayStateRecord): Promise<void> {
    for (const [hash, row] of this.records) {
      if (row.expires_at <= rec.created_at) this.records.delete(hash);
    }
    this.records.set(rec.state_hash, { ...rec, consumed_at: null });
  }

  async consume(stateHash: string, nowMs: number): Promise<EbayStateRecord | null> {
    const row = this.records.get(stateHash);
    if (!row || row.consumed_at !== null || row.expires_at <= nowMs) return null;
    row.consumed_at = nowMs; // single-threaded check-and-set: no await between
    const { consumed_at: _consumed, ...rec } = row;
    return rec;
  }
}

/** Postgres/PGlite store over `vault_ebay_oauth_state` (migrations/0014). */
export class SqlEbayStateStore implements EbayStateStore {
  sqlProvider: () => Promise<Sql>;

  constructor(sqlProvider?: () => Promise<Sql>) {
    this.sqlProvider =
      sqlProvider ??
      (async () => {
        const { getSql } = await import("../../db.ts");
        return getSql();
      });
  }

  async create(rec: EbayStateRecord): Promise<void> {
    const sql = await this.sqlProvider();
    await sql.query(`delete from vault_ebay_oauth_state where expires_at <= $1`, [
      rec.created_at,
    ]);
    await sql.query(
      `insert into vault_ebay_oauth_state
         (state_hash, environment, client_id, created_at, expires_at)
       values ($1, $2, $3, $4, $5)`,
      [rec.state_hash, rec.environment, rec.client_id, rec.created_at, rec.expires_at],
    );
  }

  async consume(stateHash: string, nowMs: number): Promise<EbayStateRecord | null> {
    const sql = await this.sqlProvider();
    // One statement: the row lock serializes concurrent callbacks, so a
    // replayed or raced state matches zero rows after the first consume.
    const rows = await sql.query(
      `update vault_ebay_oauth_state
          set consumed_at = $2
        where state_hash = $1 and consumed_at is null and expires_at > $2
        returning state_hash, environment, client_id, created_at, expires_at`,
      [stateHash, nowMs],
    );
    const row = rows[0];
    if (!row) return null;
    return {
      state_hash: String(row.state_hash),
      environment: String(row.environment) as EbayEnvironment,
      client_id: String(row.client_id),
      created_at: Number(row.created_at),
      expires_at: Number(row.expires_at),
    };
  }
}

let defaultStateStore: EbayStateStore | null = null;

/* ------------------------------------------------------------------- deps */

export interface EbayDeps {
  store?: Pick<CredentialStore, "resolveSecret" | "put">;
  fetch?: typeof fetch;
  now?: () => number;
  env?: NodeJS.ProcessEnv;
  stateStore?: EbayStateStore;
}

export function ebayEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.ECHO_VAULT_EBAY_ENABLED === "1";
}

function assertEnvironment(value: string): EbayEnvironment {
  if (value !== "sandbox" && value !== "production") {
    throw new EbayError("ebay_invalid_environment");
  }
  return value;
}

function assertGates(environment: EbayEnvironment, env: NodeJS.ProcessEnv): void {
  if (!ebayEnabled(env)) throw new EbayError("ebay_disabled");
  if (environment === "production" && env.ECHO_VAULT_EBAY_PRODUCTION_ENABLED !== "1") {
    throw new EbayError("ebay_production_disabled");
  }
}

async function resolveStore(deps: EbayDeps): Promise<NonNullable<EbayDeps["store"]>> {
  if (deps.store) return deps.store;
  const { getStore } = await import("../store.ts");
  return getStore();
}

function resolveStateStore(deps: EbayDeps): EbayStateStore {
  if (deps.stateStore) return deps.stateStore;
  defaultStateStore ??= new SqlEbayStateStore();
  return defaultStateStore;
}

/** One stored field, trimmed. Secrets are registered for redaction on sight. */
async function requireField(
  store: NonNullable<EbayDeps["store"]>,
  environment: EbayEnvironment,
  field: EbayField,
): Promise<string> {
  const ref = ebayRef(environment, field);
  const value = (await store.resolveSecret(ref))?.trim();
  if (!value) {
    throw new EbayError("ebay_credential_unavailable", `ebay_credential_unavailable: ${ref}`);
  }
  // App ID and RuName are public identifiers that ride in the authorize
  // URL; everything else is a secret.
  if (field !== "app_id" && field !== "runame") registerSecretForRedaction(value);
  return value;
}

/* ------------------------------------------------------------------- http */

interface CappedResponse {
  status: number;
  ok: boolean;
  text: string;
  contentType: string;
}

/**
 * One upstream call: timeout, redirects denied, response size capped
 * WHILE reading. Failures become bare EbayError codes — the upstream
 * error text (which can carry URLs or echoed input) never propagates.
 */
async function fetchCapped(deps: EbayDeps, url: URL, init: RequestInit): Promise<CappedResponse> {
  const policy = PROVIDER_POLICIES.ebay;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), policy.timeoutMs);
  try {
    const res = await (deps.fetch ?? fetch)(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    if (res.status >= 300 && res.status < 400) {
      throw new EbayError("ebay_redirect_denied", `ebay_redirect_denied: http_${res.status}`);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > policy.maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new EbayError("ebay_response_too_large");
        }
        chunks.push(Buffer.from(value));
      }
    }
    return {
      status: res.status,
      ok: res.ok,
      text: Buffer.concat(chunks).toString("utf8"),
      contentType: res.headers.get("content-type") ?? "",
    };
  } catch (error) {
    if (error instanceof EbayError) throw error;
    if (controller.signal.aborted) throw new EbayError("ebay_upstream_timeout");
    throw new EbayError("ebay_upstream_unavailable");
  } finally {
    clearTimeout(timer);
  }
}

function parseJson(text: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/* ----------------------------------------------------------------- tokens */

type TokenKind = "user" | "app";
const tokenCache = new Map<string, { token: string; expiresAtMs: number }>();
const tokenPending = new Map<string, Promise<string>>();

export function clearEbayTokenCacheForTests(): void {
  tokenCache.clear();
  tokenPending.clear();
}

function cacheToken(
  environment: EbayEnvironment,
  kind: TokenKind,
  token: string,
  expiresInSec: unknown,
  nowMs: number,
): void {
  registerSecretForRedaction(token);
  const ttlMs =
    typeof expiresInSec === "number" && expiresInSec > 0 ? expiresInSec * 1000 : 0;
  // No usable expires_in => use it for this call, never cache it.
  if (ttlMs > TOKEN_SKEW_MS) {
    tokenCache.set(`${environment}:${kind}`, { token, expiresAtMs: nowMs + ttlMs });
  }
}

/** POST /identity/v1/oauth2/token — reachable only from inside this module. */
async function tokenRequest(
  deps: EbayDeps,
  environment: EbayEnvironment,
  appId: string,
  certId: string,
  form: Record<string, string>,
): Promise<Record<string, unknown>> {
  const basic = Buffer.from(`${appId}:${certId}`, "utf8").toString("base64");
  registerSecretForRedaction(basic);
  const res = await fetchCapped(
    deps,
    new URL(`https://${EBAY_HOSTS[environment]}/identity/v1/oauth2/token`),
    {
      method: "POST",
      headers: {
        Authorization: `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
        "User-Agent": "Echo-Credential-Broker/1.0",
      },
      body: new URLSearchParams(form).toString(),
    },
  );
  const json = parseJson(res.text);
  if (!res.ok || !json) {
    // Status only: eBay's error body can echo request material.
    throw new EbayError("ebay_token_request_failed", `ebay_token_request_failed: http_${res.status}`);
  }
  return json;
}

async function mintToken(
  deps: EbayDeps,
  environment: EbayEnvironment,
  kind: TokenKind,
): Promise<string> {
  const store = await resolveStore(deps);
  const appId = await requireField(store, environment, "app_id");
  const certId = await requireField(store, environment, "cert_id");
  const form: Record<string, string> =
    kind === "app"
      ? { grant_type: "client_credentials", scope: EBAY_APP_SCOPE }
      : {
          grant_type: "refresh_token",
          refresh_token: await requireField(store, environment, "refresh_token"),
          scope: EBAY_SELL_SCOPES.join(" "),
        };
  const json = await tokenRequest(deps, environment, appId, certId, form);
  const token = typeof json.access_token === "string" ? json.access_token.trim() : "";
  if (!token) throw new EbayError("ebay_token_malformed");
  cacheToken(environment, kind, token, json.expires_in, (deps.now ?? Date.now)());
  return token;
}

async function accessToken(
  deps: EbayDeps,
  environment: EbayEnvironment,
  kind: TokenKind,
  force = false,
): Promise<string> {
  const key = `${environment}:${kind}`;
  const nowMs = (deps.now ?? Date.now)();
  if (!force) {
    const hit = tokenCache.get(key);
    if (hit && hit.expiresAtMs - TOKEN_SKEW_MS > nowMs) return hit.token;
    const pending = tokenPending.get(key);
    if (pending) return pending;
  } else {
    tokenCache.delete(key);
  }
  const run = mintToken(deps, environment, kind).finally(() => {
    if (tokenPending.get(key) === run) tokenPending.delete(key);
  });
  tokenPending.set(key, run);
  return run;
}

/* ------------------------------------------------------------------ oauth */

export async function beginEbayOAuth(
  input: { environment: EbayEnvironment; client_id: string },
  deps: EbayDeps = {},
): Promise<{ authorize_url: string; expires_at: string; environment: EbayEnvironment }> {
  const environment = assertEnvironment(input.environment);
  assertGates(environment, deps.env ?? process.env);
  const clientId = typeof input.client_id === "string" ? input.client_id.trim() : "";
  if (!clientId || clientId.length > 200 || /[\u0000-\u001f\u007f]/.test(clientId)) {
    throw new EbayError("ebay_invalid_client");
  }
  const store = await resolveStore(deps);
  const appId = await requireField(store, environment, "app_id");
  const runame = await requireField(store, environment, "runame");

  const nowMs = (deps.now ?? Date.now)();
  const state = randomBytes(32).toString("base64url");
  await resolveStateStore(deps).create({
    state_hash: createHash("sha256").update(state, "utf8").digest("hex"),
    environment,
    client_id: clientId,
    created_at: nowMs,
    expires_at: nowMs + STATE_TTL_MS,
  });

  const url = new URL(`https://${EBAY_AUTH_HOSTS[environment]}/oauth2/authorize`);
  url.search = new URLSearchParams({
    client_id: appId,
    redirect_uri: runame,
    response_type: "code",
    scope: EBAY_SELL_SCOPES.join(" "),
    state,
  }).toString();
  return {
    authorize_url: url.toString(),
    expires_at: new Date(nowMs + STATE_TTL_MS).toISOString(),
    environment,
  };
}

function callbackPage(status: number, message: string): Response {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<title>eBay authorization</title></head><body><p>${message}</p></body></html>`,
    {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

/**
 * eBay's redirect back (the RuName accept URL must point at
 * EBAY_CALLBACK_PATH on this broker). Every outcome is a generic page:
 * no code, state, token, environment detail or upstream error is echoed.
 */
export async function handleEbayCallback(request: Request, deps: EbayDeps = {}): Promise<Response> {
  const env = deps.env ?? process.env;
  if (!ebayEnabled(env)) return callbackPage(404, "Not found.");
  if (request.method !== "GET") return callbackPage(405, "Method not allowed.");

  let params: URLSearchParams;
  try {
    params = new URL(request.url).searchParams;
  } catch {
    return callbackPage(400, "eBay authorization failed. Start the authorization again.");
  }
  const state = params.get("state") ?? "";
  const code = params.get("code") ?? "";
  if (code) registerSecretForRedaction(code);
  if (!state) return callbackPage(400, "eBay authorization failed. Start the authorization again.");

  // Consume FIRST, atomically: replay, expiry, a declined consent
  // (error=...) and a missing code all burn the state exactly once.
  const nowMs = (deps.now ?? Date.now)();
  let rec: EbayStateRecord | null;
  try {
    rec = await resolveStateStore(deps).consume(
      createHash("sha256").update(state, "utf8").digest("hex"),
      nowMs,
    );
  } catch {
    return callbackPage(502, "eBay authorization could not be completed. Try again.");
  }
  if (!rec || !code || params.has("error")) {
    return callbackPage(400, "eBay authorization failed. Start the authorization again.");
  }

  try {
    const environment = assertEnvironment(rec.environment);
    assertGates(environment, env); // a kill switch flipped mid-consent still wins
    const store = await resolveStore(deps);
    const appId = await requireField(store, environment, "app_id");
    const certId = await requireField(store, environment, "cert_id");
    const runame = await requireField(store, environment, "runame");
    const json = await tokenRequest(deps, environment, appId, certId, {
      grant_type: "authorization_code",
      code,
      redirect_uri: runame,
    });
    const refresh = typeof json.refresh_token === "string" ? json.refresh_token.trim() : "";
    if (!refresh) throw new EbayError("ebay_token_malformed");
    registerSecretForRedaction(refresh);
    await store.put({
      provider: "ebay",
      account: `${environment}_refresh_token`,
      type: "bearer",
      secret: refresh,
      source: "ebay-oauth-callback",
    });
    const access = typeof json.access_token === "string" ? json.access_token.trim() : "";
    if (access) cacheToken(environment, "user", access, json.expires_in, nowMs);
    else tokenCache.delete(`${environment}:user`); // refresh token changed under any cache
    return callbackPage(200, "eBay authorization complete. You can close this window.");
  } catch {
    return callbackPage(502, "eBay authorization could not be completed. Try again.");
  }
}

/* ---------------------------------------------------------------- request */

export async function ebayRequest(
  input: { environment: EbayEnvironment; method: string; path: string; body?: unknown },
  deps: EbayDeps = {},
): Promise<{
  status: number;
  ok: boolean;
  json: unknown;
  text: string | null;
  environment: EbayEnvironment;
}> {
  const environment = assertEnvironment(input.environment);
  assertGates(environment, deps.env ?? process.env);
  const method = typeof input.method === "string" ? input.method.toUpperCase() : "";

  let url: URL;
  try {
    url = buildEbayUrl(environment, method, input.path);
  } catch {
    throw new EbayError("ebay_route_not_allowed");
  }

  let serialized: string | undefined;
  if (input.body != null) {
    if (method === "GET") throw new EbayError("ebay_invalid_request");
    serialized = typeof input.body === "string" ? input.body : JSON.stringify(input.body);
    if (typeof serialized !== "string") throw new EbayError("ebay_invalid_request");
    if (Buffer.byteLength(serialized) > PROVIDER_POLICIES.ebay.maxRequestBytes) {
      throw new EbayError("ebay_request_too_large");
    }
  }

  // Browse/Taxonomy are application APIs; everything allowlisted else is
  // a Sell API acting as the consenting seller.
  const kind: TokenKind =
    url.pathname.startsWith("/buy/browse/") || url.pathname.startsWith("/commerce/taxonomy/")
      ? "app"
      : "user";

  const call = async (token: string): Promise<CappedResponse> =>
    fetchCapped(deps, url, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/json",
        "Content-Language": "en-US",
        "X-EBAY-C-MARKETPLACE-ID": "EBAY_US",
        "User-Agent": "Echo-Credential-Broker/1.0",
        ...(serialized !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      ...(serialized !== undefined ? { body: serialized } : {}),
    });

  let res = await call(await accessToken(deps, environment, kind));
  if (res.status === 401 && method === "GET") {
    // One re-mint + retry, GET only. Writes are never blindly replayed.
    res = await call(await accessToken(deps, environment, kind, true));
  }

  let json: unknown = null;
  if (
    res.text &&
    (res.contentType.includes("json") || res.text.startsWith("{") || res.text.startsWith("["))
  ) {
    try {
      json = redactValue(JSON.parse(res.text));
    } catch {
      json = null;
    }
  }
  return {
    status: res.status,
    ok: res.ok,
    json,
    text: json == null && res.text ? redactString(res.text).slice(0, 4096) : null,
    environment,
  };
}
