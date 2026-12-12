/**
 * Dedicated eBay read path. Writes remain unavailable even when both
 * environment switches are enabled. Only the operator can configure public
 * OAuth identifiers and the expected seller. The vault holds the secrets.
 * An approval and its single-use SQL state refer to the same configuration
 * and credential version. Never register caller-supplied callback parameters.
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
  registeredSecretCount,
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
  binding_hash: string;
  created_at: number;
  expires_at: number;
}

export interface EbayStateStore {
  admitCallback(nowMs: number): Promise<boolean>;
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
  private bucket = -1;
  private count = 0;
  async admitCallback(nowMs: number) {
    const bucket = Math.floor(nowMs / 60_000);
    if (this.bucket < bucket) {
      this.bucket = bucket;
      this.count = 0;
    }
    return ++this.count <= 60;
  }

  async create(rec: EbayStateRecord): Promise<void> {
    for (const [hash, row] of this.records) {
      if (row.expires_at <= rec.created_at) this.records.delete(hash);
    }
    this.records.set(rec.state_hash, { ...rec, consumed_at: null });
  }

  async consume(stateHash: string, nowMs: number): Promise<EbayStateRecord | null> {
    const row = this.records.get(stateHash);
    if (!row || row.consumed_at !== null || row.created_at > nowMs || row.expires_at <= nowMs)
      return null;
    row.consumed_at = nowMs; // single-threaded check-and-set: no await between
    const { consumed_at: _consumed, ...rec } = row;
    return rec;
  }
}

/** Postgres/PGlite state and rate limit (migration 0015). */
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

  async admitCallback(nowMs: number): Promise<boolean> {
    const sql = await this.sqlProvider();
    const rows = await sql.query(
      `insert into vault_ebay_callback_window as w
      (singleton, bucket, attempts) values (true, $1, 1)
      on conflict (singleton) do update
        set bucket = greatest(w.bucket, excluded.bucket),
            attempts = case when w.bucket < excluded.bucket then 1 else w.attempts + 1 end
        where w.bucket < excluded.bucket or w.attempts < 60
      returning attempts`,
      [Math.floor(nowMs / 60_000)],
    );
    return rows.length === 1;
  }

  async create(rec: EbayStateRecord): Promise<void> {
    const sql = await this.sqlProvider();
    await sql.query(`delete from vault_ebay_oauth_state where expires_at <= $1`, [rec.created_at]);
    await sql.query(
      `insert into vault_ebay_oauth_state
         (state_hash, environment, client_id, created_at, expires_at, binding_hash)
       values ($1, $2, $3, $4, $5, $6)`,
      [
        rec.state_hash,
        rec.environment,
        rec.client_id,
        rec.created_at,
        rec.expires_at,
        rec.binding_hash,
      ],
    );
  }

  async consume(stateHash: string, nowMs: number): Promise<EbayStateRecord | null> {
    const sql = await this.sqlProvider();
    // One statement: the row lock serializes concurrent callbacks, so a
    // replayed or raced state matches zero rows after the first consume.
    const rows = await sql.query(
      `update vault_ebay_oauth_state
          set consumed_at = $2
        where state_hash = $1 and consumed_at is null and created_at <= $2 and expires_at > $2
        returning state_hash, environment, client_id, created_at, expires_at, binding_hash`,
      [stateHash, nowMs],
    );
    const row = rows[0];
    if (!row) return null;
    return {
      state_hash: String(row.state_hash),
      environment: String(row.environment) as EbayEnvironment,
      client_id: String(row.client_id),
      binding_hash: String(row.binding_hash),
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

// Public application identifiers belong in operator configuration, never in
// the secret registry. Do not exempt URLs or identifiers from output redaction.
function publicConfig(environment: EbayEnvironment, deps: EbayDeps) {
  const env = deps.env ?? process.env;
  assertGates(environment, env);
  const prefix = "ECHO_VAULT_EBAY_" + environment.toUpperCase() + "_";
  const field = (name: string) => {
    const value = env[prefix + name];
    if (!value || !/^[a-zA-Z0-9_.~-]{1,200}$/.test(value))
      throw new EbayError("ebay_configuration_unavailable");
    return value;
  };
  return { appId: field("APP_ID"), runame: field("RUNAME"), seller: field("EXPECTED_USER_ID") };
}

// Never evict secrets to make room for new values. An exhausted eBay budget
// refuses the operation. Untrusted request parameters never reach this set.
function remember(value: string) {
  if (!value || value.length > 8192 || registeredSecretCount() >= 2048) {
    throw new EbayError("ebay_redaction_unavailable");
  }
  registerSecretForRedaction(value);
}

async function snapshot(
  environment: EbayEnvironment,
  deps: EbayDeps,
  kind: "app" | "user" | "consent",
) {
  const config = publicConfig(environment, deps);
  const store = await resolveStore(deps);
  const read = async (field: "cert_id" | "refresh_token") => {
    if (registeredSecretCount() >= 2048) throw new EbayError("ebay_redaction_unavailable");
    try {
      const value = (await store.resolveSecret(ebayRef(environment, field)))?.trim();
      if (value) remember(value);
      return value;
    } catch {
      throw new EbayError("ebay_credential_unavailable");
    }
  };
  const certId = await read("cert_id");
  const refresh = kind === "app" ? undefined : await read("refresh_token");
  if (!certId || (kind === "user" && !refresh)) {
    const missing = !certId ? "cert_id" : "refresh_token";
    throw new EbayError(
      "ebay_credential_unavailable",
      "ebay_credential_unavailable: " + ebayRef(environment, missing),
    );
  }
  // Only the digest participates in approval/state. Rotate on any change,
  // including first enrollment. Do not put raw credential values in plans.
  const version = createHash("sha256")
    .update(
      JSON.stringify([
        environment,
        config.appId,
        config.runame,
        config.seller,
        certId,
        refresh ?? null,
      ]),
    )
    .digest("hex");
  return { ...config, certId, refresh, version, store };
}

export async function ebayApprovalBinding(environment: EbayEnvironment, deps: EbayDeps) {
  const { version, seller } = await snapshot(environment, deps, "consent");
  return { version, seller };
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
// Four slots. An old request cannot populate the new version's cache entry.
const tokenCache = new Map<string, { version: string; token: string; expiresAtMs: number }>();
export function clearEbayTokenCacheForTests(): void {
  tokenCache.clear();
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
  remember(basic);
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
    throw new EbayError(
      "ebay_token_request_failed",
      `ebay_token_request_failed: http_${res.status}`,
    );
  }
  return json;
}

async function accessToken(
  deps: EbayDeps,
  environment: EbayEnvironment,
  kind: TokenKind,
  force = false,
): Promise<string> {
  const { version, appId, certId, refresh } = await snapshot(environment, deps, kind);
  const key = environment + ":" + kind;
  const nowMs = (deps.now ?? Date.now)();
  const hit = tokenCache.get(key);
  if (!force && hit?.version === version && hit.expiresAtMs - nowMs > TOKEN_SKEW_MS)
    return hit.token;
  tokenCache.delete(key);
  const form: Record<string, string> =
    kind === "app"
      ? { grant_type: "client_credentials", scope: EBAY_APP_SCOPE }
      : { grant_type: "refresh_token", refresh_token: refresh!, scope: EBAY_SELL_SCOPES.join(" ") };
  const json = await tokenRequest(deps, environment, appId, certId, form);
  const token = typeof json.access_token === "string" ? json.access_token.trim() : "";
  if (!token) throw new EbayError("ebay_token_malformed");
  remember(token);
  if (
    typeof json.expires_in === "number" &&
    Number.isFinite(json.expires_in) &&
    json.expires_in * 1000 > TOKEN_SKEW_MS
  ) {
    tokenCache.set(key, { version, token, expiresAtMs: nowMs + json.expires_in * 1000 });
  }
  return token;
}

/* ------------------------------------------------------------------ oauth */

export async function beginEbayOAuth(
  input: { environment: EbayEnvironment; client_id: string; approvedVersion?: string },
  deps: EbayDeps = {},
): Promise<{ authorize_url: string; expires_at: string; environment: EbayEnvironment }> {
  const environment = assertEnvironment(input.environment);
  assertGates(environment, deps.env ?? process.env);
  const clientId = typeof input.client_id === "string" ? input.client_id.trim() : "";
  if (!clientId || clientId.length > 200 || /[\u0000-\u001f\u007f]/.test(clientId)) {
    throw new EbayError("ebay_invalid_client");
  }
  const { appId, runame, version } = await snapshot(environment, deps, "consent");
  if (input.approvedVersion !== undefined && version !== input.approvedVersion)
    throw new EbayError("ebay_approval_changed");

  const nowMs = (deps.now ?? Date.now)();
  const state = randomBytes(32).toString("base64url");
  await resolveStateStore(deps).create({
    state_hash: createHash("sha256").update(state, "utf8").digest("hex"),
    environment,
    client_id: clientId,
    binding_hash: version,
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
  if (redactString(url.toString()) !== url.toString())
    throw new EbayError("ebay_public_config_conflict");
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

  const refuse = () =>
    callbackPage(400, "eBay authorization failed. Start the authorization again.");
  if (request.url.length > 8192) return refuse();
  try {
    const nowMs = (deps.now ?? Date.now)();
    const states = resolveStateStore(deps);
    if (!(await states.admitCallback(nowMs))) return callbackPage(429, "Please try again later.");
    const params = new URL(request.url).searchParams;
    const state = params.get("state") ?? "";
    if (params.getAll("state").length !== 1 || !/^[A-Za-z0-9_-]{43}$/.test(state)) return refuse();
    const rec = await states.consume(createHash("sha256").update(state).digest("hex"), nowMs);
    const code = params.get("code") ?? "";
    if (
      !rec ||
      params.has("error") ||
      params.getAll("code").length !== 1 ||
      !/^[\x21-\x7e]{1,4096}$/.test(code)
    )
      return refuse();
    const environment = assertEnvironment(rec.environment);
    const { version, seller, appId, certId, runame, store } = await snapshot(
      environment,
      deps,
      "consent",
    );
    if (rec.binding_hash !== version) return refuse();
    const json = await tokenRequest(deps, environment, appId, certId, {
      grant_type: "authorization_code",
      code,
      redirect_uri: runame,
    });
    const refresh = typeof json.refresh_token === "string" ? json.refresh_token.trim() : "";
    const access = typeof json.access_token === "string" ? json.access_token.trim() : "";
    if (!refresh || !access) return refuse();
    remember(refresh);
    remember(access);
    // The identity resource is fixed here and never exposed to the caller.
    const identityHost = environment === "sandbox" ? "apiz.sandbox.ebay.com" : "apiz.ebay.com";
    const identity = await fetchCapped(
      deps,
      new URL("https://" + identityHost + "/commerce/identity/v1/user/"),
      {
        method: "GET",
        headers: { Authorization: "Bearer " + access, Accept: "application/json" },
      },
    );
    if (!identity.ok || parseJson(identity.text)?.userId !== seller) return refuse();
    if ((await ebayApprovalBinding(environment, deps)).version !== version) return refuse();
    await store.put({
      provider: "ebay",
      account: environment + "_refresh_token",
      type: "bearer",
      secret: refresh,
      source: "ebay-oauth-callback",
    });
    tokenCache.delete(environment + ":user");
    return callbackPage(200, "eBay authorization complete. You can close this window.");
  } catch {
    return refuse();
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

  // No authoritative category/price reconciliation and durable publication
  // budget yet. A client switch or an approval must never lift this hold.
  if (method !== "GET") throw new EbayError("ebay_writes_disabled");
  if (input.body !== undefined) throw new EbayError("ebay_invalid_request");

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
      },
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
