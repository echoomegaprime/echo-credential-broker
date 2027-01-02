/**
 * One opaque transfer: clipboard -> vault.
 *
 * The caller (an agent, through the SDK cap) names the site and the account and
 * gets states back. The key is read by this process, sent over HTTPS to the
 * vault's write-only import channel and forgotten. It is never returned, logged
 * or written to a file, and no error text from below is passed on.
 *
 * The owner approves every transfer on Telegram. Nothing here can approve one.
 */
import { createHash, randomBytes } from "node:crypto";
import { notAKey } from "./shapes.mjs";

const SITE = /^(?=.{3,80}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
/** No key prefix at the start or after a separator: the vault refuses such a name. */
const ACCOUNT = /^(?!(?:.*[._-])?(?:xai|sk|hf|gsk|gh[pousr]|github_pat|[srp]k|whsec)[-_])[a-z0-9][a-z0-9._-]{0,38}[a-z0-9]$/;
const CODE = /^[a-z0-9_]{1,64}$/;
export const MAX_WAIT_S = 180;
/** How long a key that was not stored stays on the clipboard for another try. */
const PUT_BACK_MS = 10 * 60 * 1000;

export class ClipInputError extends Error {}

/** Checks what the caller asked for. Anything unexpected is refused, so a key cannot be passed in by mistake. */
export function readRequest(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new ClipInputError("send a JSON object");
  const extra = Object.keys(raw).filter((k) => !["site", "account", "wait_seconds", "take_current", "preview"].includes(k));
  if (extra.length > 0) throw new ClipInputError("only site, account, wait_seconds, take_current and preview are accepted; never send a key");
  const { site, account, wait_seconds: wait = 90, take_current: takeCurrent = false, preview = false } = raw;
  if (typeof site !== "string" || !SITE.test(site) || site.startsWith("www.")) throw new ClipInputError("site must be a lowercase domain such as x.ai");
  if (typeof account !== "string" || !ACCOUNT.test(account)) {
    throw new ClipInputError("account must be 2 to 40 lowercase letters, digits, dots, dashes or underscores, and not look like a key");
  }
  if (!Number.isInteger(wait) || wait < 5 || wait > MAX_WAIT_S) throw new ClipInputError(`wait_seconds must be a whole number from 5 to ${MAX_WAIT_S}`);
  if (typeof takeCurrent !== "boolean" || typeof preview !== "boolean") throw new ClipInputError("take_current and preview must be true or false");
  return { site, account, waitMs: wait * 1000, takeCurrent, preview };
}

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));

/** Waits for a copy that can be the key. Other copies are left alone and only counted. */
async function takeKey(req, clip, now, onState) {
  const until = now() + req.waitMs;
  let ignored = 0;
  let reason = null;
  onState({ state: "armed" });
  for (let first = true; ; first = false) {
    const text = first && req.takeCurrent ? await clip.now() : await clip.next(Math.max(0, until - now()));
    if (text !== null) {
      const trimmed = text.trim();
      reason = notAKey(trimmed, req.site);
      if (reason === null) return { key: trimmed, ignored };
      ignored++;
    }
    if (req.takeCurrent || now() >= until) return { key: null, ignored, reason };
  }
}

/**
 * @param req   from readRequest
 * @param env   { vault, node, clip, fetch, now?, sleep?, onState?, aborted? }
 * @returns the last state; always one of the documented ones
 */
export async function transfer(req, env) {
  const now = env.now ?? Date.now;
  const sleep = env.sleep ?? sleepMs;
  const aborted = env.aborted ?? (() => false);
  const onState = env.onState ?? (() => undefined);
  const { clip } = env;
  const done = (state) => {
    onState(state);
    return state;
  };

  /** `json` is null for any answer that is not complete JSON; the caller decides what that means. */
  const call = async (path, body, bearer) => {
    try {
      const res = await env.fetch(`${env.vault}/api/import/${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(20_000),
      });
      const json = await res.json().catch(() => null);
      return { status: res.status, json: json !== null && typeof json === "object" ? json : null };
    } catch {
      return { status: 0, json: null };
    }
  };
  const code = (value, fallback) => (typeof value === "string" && CODE.test(value) ? value : fallback);
  /** A key of ours is on the clipboard: wipe it later, and keep the helper until then. */
  const wipeLater = () => {
    clip.keepOpen = true;
    clip.wipeTimer = setTimeout(() => void clip.clear().catch(() => false).finally(() => clip.close()), env.putBackMs ?? PUT_BACK_MS);
  };

  let taken;
  try {
    taken = await takeKey(req, clip, now, onState);
  } catch {
    return done(aborted() ? { state: "cancelled" } : { state: "failed", error: "clipboard_unavailable" });
  }
  if (aborted()) return done({ state: "cancelled" });
  if (taken.key === null) return done({ state: "nothing_copied", ignored_copies: taken.ignored, ...(taken.reason ? { last_ignored: taken.reason } : {}) });

  const key = taken.key;
  onState({ state: "asking_owner" });
  const session = randomBytes(32).toString("base64url");
  const terms = { node: env.node, planned: 1, apply: !req.preview, include_generic: false, target: { site: req.site, account: req.account } };
  const began = await call("begin", { ...terms, session_hash: createHash("sha256").update(session, "utf8").digest("hex") });
  const asked = began.status === 200 && typeof began.json?.approval_id === "string";
  // A vault that does not name the entry in the prompt would also store under another name. Do not use it.
  if (!asked || began.json.target_shown !== true) {
    const held = await clip.hold().catch(() => false);
    if (held) wipeLater();
    return done({ state: "failed", error: asked ? "vault_too_old" : code(began.json?.error, "vault_unreachable"), key_on_clipboard: held });
  }
  const wiped = await clip.clear().catch(() => false);
  const approvalId = began.json.approval_id;
  const expires = Date.parse(began.json.expires_at) || now() + 30 * 60 * 1000;
  onState({
    state: "waiting_for_owner",
    pairing_code: code(String(began.json.pairing_code).toLowerCase(), "").toUpperCase(),
    expires_at: new Date(expires).toISOString(),
    clipboard_wiped: wiped,
  });

  const name = { site: req.site, account: req.account };
  /** Not stored, or not known to be: give the only copy back for a while, so the key need not be made again. */
  const giveBack = async (state) => {
    const back = await clip.put(key).catch(() => false);
    if (back) wipeLater();
    return done({ ...state, key_on_clipboard: back });
  };

  // 1. Wait for the owner with an empty list, so the key leaves this machine only after a yes.
  for (;;) {
    if (aborted()) return giveBack({ state: "cancelled" });
    const res = await call("submit", { ...terms, approval_id: approvalId, items: [] }, session);
    if (res.status === 200 && res.json?.approved === true) {
      if (aborted()) return giveBack({ state: "cancelled" });
      break;
    }
    const error = code(res.json?.error, "vault_unreachable");
    if (error === "approval_denied") return done({ state: "denied" });
    if (now() >= expires || error === "session_expired") return giveBack({ state: "expired" });
    if (error !== "approval_pending" && res.status !== 0 && res.status < 500) return giveBack({ state: "failed", error });
    await sleep(3000);
  }

  // 2. Send it. Once it has been sent, only a complete answer says whether it was stored.
  const item = {
    fingerprint: createHash("sha256").update(session).update(key, "utf8").digest("hex").slice(0, 16),
    detector: "clipboard",
    provider: req.site,
    key_name: req.account,
    secret: key,
    sources: [{ path: "clipboard", line: 1 }],
  };
  let result = null;
  for (let attempt = 0; attempt < 4 && result === null; attempt++) {
    if (attempt > 0) await sleep(3000);
    const res = await call("submit", { ...terms, approval_id: approvalId, items: [item] }, session);
    const clear = res.json !== null && (res.status === 200 ? res.json.ok === true && Array.isArray(res.json.entries) : res.status >= 400 && res.status < 500);
    if (!clear) continue;
    const status = res.status === 200 ? code(res.json.entries[0]?.status, "not_stored") : code(res.json.error, "not_stored");
    // After a lost answer, a refusal can also mean that the lost one had stored it.
    const stored = ["imported", "would_import", "exists", "already_stored"].includes(status);
    result = stored || attempt === 0 ? status : "unsure";
  }
  await call("finish", { ...terms, approval_id: approvalId }, session);
  if (result === "imported") return done({ state: "stored", ...name });
  // The same key was in the vault already, under this name or another one.
  if (result === "exists" || result === "already_stored") return done({ state: "already_stored", ...name });
  if (result === "would_import") return giveBack({ state: "preview_ok", ...name });
  if (result === "identity_conflict") return giveBack({ state: "name_taken", ...name });
  if (result === null || result === "unsure") return giveBack({ state: "check_vault", ...name });
  return giveBack({ state: "failed", error: result });
}
