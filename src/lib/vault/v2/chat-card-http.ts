// library-first: fleet lib_search (CORS helper) → no hits (2026-12-06); reuses card-pages.ts readLimited
/**
 * HTTP surface of the in-chat entry card (docs/IN-CHAT-CARD.md):
 *
 *   POST /api/card/redeem
 *   content-type: application/json
 *   x-echo-vault-card: chat-redeem
 *   {"card_id","cap","verifier","secret"|"cookies","account"?,"purpose"?}  → store
 *   {"card_id","cap","verifier","cancel":true}                              → expire the card
 *
 * The caller is the card widget running in a sandboxed iframe of an MCP host.
 * Authentication is the capability + verifier in the body (chat-card.ts); there
 * is NO cookie, no Authorization header and no ambient credential, so CORS is
 * not what protects this route. It is still kept tight: the custom header and
 * the JSON content type make every browser request preflighted, the preflight
 * answers only for an allowed origin, and every answer is `no-store`.
 *
 * Allowed origins: ECHO_VAULT_CARD_WIDGET_ORIGINS (comma list of `https://host`
 * or `https://*.suffix`, and `null` for a host that sandboxes without a
 * same-origin proxy). Unset: any https origin and "null" (the capability, not
 * the origin, is the guard; hosts' widget origins are per-host and per-
 * conversation).
 *
 * Responses are fixed codes and metadata (entry label, fingerprint, length).
 * Never a value, never the capability, never the verifier. They are written
 * with JSON.stringify directly: nothing here is a secret, and the redaction
 * layer could corrupt a hex fingerprint that happens to match a pattern.
 */
import { log } from "../log.ts";
import { MAX_COOKIE_CARD_BODY_BYTES, readLimited } from "./card-pages.ts";
import { redeemChatCard, type ChatCardDeps, type ChatCardRedeemResult } from "./chat-card.ts";

export const CHAT_CARD_HEADER = "x-echo-vault-card";
export const CHAT_CARD_HEADER_VALUE = "chat-redeem";

const STATUS: Record<string, number> = {
  invalid_capability: 403,
  capability_expired: 410,
  capability_spent: 410,
  too_many_attempts: 429,
  disabled: 403,
  invalid_token: 404,
  expired: 410,
  already_used: 410,
  invalid_input: 400,
  entry_exists: 409,
  entry_gone: 410,
  vault_unavailable: 503,
  store_failed: 500,
};

/** Is this request Origin allowed to call the redeem route from a browser? */
export function widgetOriginAllowed(origin: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env.ECHO_VAULT_CARD_WIDGET_ORIGINS?.trim();
  if (!raw) return origin === "null" || /^https:\/\/[^/\s]+$/.test(origin);
  for (const item of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    if (item === origin) return true;
    const m = /^(https:\/\/)\*\.([^/*\s]+)$/.exec(item);
    if (m && origin.startsWith(m[1]) && origin.endsWith(`.${m[2]}`) && origin.length > m[1].length + m[2].length + 1) {
      // The wildcard stands for one or more labels, never for an empty string or a port-less lookalike.
      const host = origin.slice(m[1].length);
      if (/^[a-z0-9.-]+$/i.test(host)) return true;
    }
  }
  return false;
}

function headersFor(origin: string | null, allowed: boolean): Record<string, string> {
  const h: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    pragma: "no-cache",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    vary: "Origin",
  };
  if (origin !== null && allowed) {
    h["access-control-allow-origin"] = origin;
    h["access-control-allow-methods"] = "POST, OPTIONS";
    h["access-control-allow-headers"] = `content-type, ${CHAT_CARD_HEADER}`;
    h["access-control-max-age"] = "600";
  }
  return h;
}

function answer(status: number, body: unknown, origin: string | null, allowed: boolean): Response {
  return new Response(JSON.stringify(body), { status, headers: headersFor(origin, allowed) });
}

function publicResult(r: ChatCardRedeemResult): Record<string, unknown> {
  if (!r.ok) {
    const out: Record<string, unknown> = { ok: false, error: r.code, message: r.message, retryable: r.retryable };
    if (r.detail) out.detail = r.detail;
    return out;
  }
  if (r.cancelled) return { ok: true, cancelled: true };
  const e = r.entry;
  return {
    ok: true,
    reentry: r.reentry === true,
    entry: e
      ? {
          id: e.id,
          site: e.site,
          account: e.account,
          purpose: e.purpose,
          label: e.label,
          kind: e.kind,
          is_default: e.is_default,
          fingerprint: e.fingerprint,
          secret_length: e.secret_length,
        }
      : null,
    ...(r.cookies ? { cookies: r.cookies } : {}),
  };
}

/** Entry point for OPTIONS and POST /api/card/redeem. `deps` is the cards/caps wiring; production passes nothing. */
export async function handleChatCardRedeem(request: Request, deps: ChatCardDeps = {}): Promise<Response> {
  const env = deps.env ?? process.env;
  const origin = request.headers.get("origin");
  const allowed = origin === null ? true : widgetOriginAllowed(origin, env);
  try {
    const method = request.method.toUpperCase();
    if (method === "OPTIONS") {
      return allowed && origin !== null
        ? new Response(null, { status: 204, headers: headersFor(origin, true) })
        : new Response(null, { status: 403, headers: headersFor(null, false) });
    }
    if (method !== "POST") {
      return new Response(JSON.stringify({ ok: false, error: "method_not_allowed" }), {
        status: 405,
        headers: { ...headersFor(null, false), allow: "POST, OPTIONS" },
      });
    }
    if (!allowed) {
      log.warn("vault_chat_card_redeem_rejected", { reason: "origin_not_allowed" });
      return answer(403, { ok: false, error: "origin_not_allowed" }, null, false);
    }
    const contentType = (request.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
    if (contentType !== "application/json" || (request.headers.get(CHAT_CARD_HEADER) ?? "").trim().toLowerCase() !== CHAT_CARD_HEADER_VALUE) {
      log.warn("vault_chat_card_redeem_rejected", { reason: "shape" });
      return answer(415, { ok: false, error: "unsupported_request" }, origin, allowed);
    }
    const raw = await readLimited(request, MAX_COOKIE_CARD_BODY_BYTES);
    if (raw === null) return answer(413, { ok: false, error: "body_too_large", retryable: true }, origin, allowed);
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return answer(400, { ok: false, error: "invalid_json", retryable: true }, origin, allowed);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return answer(400, { ok: false, error: "invalid_body", retryable: true }, origin, allowed);
    }
    const result = await redeemChatCard(body as Record<string, unknown>, deps);
    return answer(result.ok ? 200 : (STATUS[result.code] ?? 400), publicResult(result), origin, allowed);
  } catch (err) {
    // Fixed code only: an unexpected error's text is never logged or returned.
    log.error("vault_chat_card_redeem_error", { code: err instanceof Error ? err.name : "unknown" });
    return answer(500, { ok: false, error: "internal_error", retryable: true }, origin, allowed);
  }
}
