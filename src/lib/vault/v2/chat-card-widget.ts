// library-first: fleet lib_search (postMessage JSON-RPC client, HTML escaping) → no hits (2026-12-06)
/**
 * The in-chat entry card as an MCP App (`ui://` resource, MIME
 * `text/html;profile=mcp-app`). docs/IN-CHAT-CARD.md has the design, the spec
 * citations and the threat analysis.
 *
 * Rules this file enforces (and chat-card.test.ts asserts on the output):
 *   - The page is STATIC. No card data, site, reason or account is ever written
 *     into the HTML; it arrives at runtime through the host and is rendered
 *     with `textContent` only. There is no innerHTML / outerHTML /
 *     insertAdjacentHTML / document.write / eval / new Function anywhere.
 *   - Strict CSP in a `<meta>` (it intersects with whatever the host adds):
 *     default-src 'none'; the one inline script and the one inline style are
 *     allowed by hash, not 'unsafe-inline'; connect-src is the vault origin
 *     only; no images, fonts, frames, forms or base URI.
 *   - The typed value lives in one input element. On Save it is read once, put
 *     in the JSON body of a single fetch() to the vault origin, and the input is
 *     cleared before the request is even sent. It is NEVER passed to
 *     ui/message, ui/update-model-context, a tools/call, the DOM as text, the
 *     URL, localStorage/sessionStorage/cookies or the console. There is no <form>
 *     (so no password-manager "save" prompt) and the field is
 *     autocomplete="new-password".
 *   - The only things the widget tells the host: a tool call
 *     `entry_card_open {card_id, challenge}` and a one-line status message that
 *     contains the card id and a fixed sentence.
 */
import { createHash } from "node:crypto";
import { CHAT_CARD_META_KEY } from "./chat-card.ts";

export const CARD_WIDGET_URI = "ui://echo-vault/entry-card";
export const CARD_WIDGET_MIME = "text/html;profile=mcp-app";
export const UI_EXTENSION_ID = "io.modelcontextprotocol/ui";

const STYLE = [
  ":root{color-scheme:light dark}",
  "body{margin:0;font:14px/1.45 system-ui,sans-serif;color:CanvasText;background:Canvas}",
  "main{padding:12px;max-width:34rem}",
  "h1{font-size:1rem;margin:0 0 .5rem}",
  "dl{margin:.25rem 0 .75rem;display:grid;grid-template-columns:max-content 1fr;gap:.2rem .75rem}",
  "dt{opacity:.7}dd{margin:0;overflow-wrap:anywhere}",
  "label{display:block;margin:.6rem 0 .2rem;font-weight:600}",
  "input,textarea{box-sizing:border-box;width:100%;padding:.5rem;font:inherit;color:inherit;background:Field;border:1px solid GrayText;border-radius:.35rem}",
  "textarea{min-height:7rem;font-family:ui-monospace,monospace}",
  ".row{display:flex;gap:.5rem;margin-top:.75rem;align-items:center}",
  "button{padding:.5rem .9rem;font:inherit;font-weight:600;border-radius:.35rem;border:1px solid GrayText;background:ButtonFace;color:ButtonText}",
  "button.primary{background:Highlight;color:HighlightText;border-color:Highlight}",
  "button:disabled{opacity:.5}",
  ".note{margin:.6rem 0 0;padding:.5rem;border:1px solid GrayText;border-radius:.35rem}",
  ".err{border-color:#c5221f;color:#c5221f}.muted{opacity:.7;font-size:.85rem}",
  "[hidden]{display:none!important}",
].join("");

// The script is a plain string with NO template literals and NO data interpolated into it.
const SCRIPT = String.raw`(function () {
  "use strict";
  var CARD_RE = /^vc_[0-9a-f]{32}$/;
  var CAP_RE = /^[A-Za-z0-9_-]{43}$/;
  var META_KEY = ${JSON.stringify(CHAT_CARD_META_KEY)};
  var root = document.getElementById("root");
  var state = { phase: "waiting", cardId: null, verifier: null, cap: null, redeemUrl: null, view: null,
                expiresMs: 0, input: null, account: null, purpose: null, note: "", noteIsError: false,
                saved: null, timer: null, countdown: null, busy: false };
  var nextId = 1;
  var pending = {};

  function post(msg) { window.parent.postMessage(msg, "*"); }
  function request(method, params) {
    return new Promise(function (resolve, reject) {
      var id = nextId++;
      pending[id] = { resolve: resolve, reject: reject };
      post({ jsonrpc: "2.0", id: id, method: method, params: params });
    });
  }
  function notify(method, params) { post({ jsonrpc: "2.0", method: method, params: params || {} }); }

  function b64url(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function makeVerifier() { return b64url(crypto.getRandomValues(new Uint8Array(32))); }
  function challengeOf(verifier) {
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)).then(function (d) { return b64url(new Uint8Array(d)); });
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = String(text);
    return n;
  }
  function row(dl, k, v) { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); }

  function wipe() {
    if (state.input) state.input.value = "";
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    state.cap = null;
    state.verifier = null;
  }
  function setPhase(p, note, isError) { state.phase = p; state.note = note || ""; state.noteIsError = !!isError; render(); }
  function fixedNote(n) { return typeof n === "string" ? n.slice(0, 300) : ""; }

  function remainingMs() { return state.expiresMs - Date.now(); }
  function fmt(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    return Math.floor(s / 60) + ":" + (s % 60 < 10 ? "0" : "") + (s % 60);
  }
  function tick() {
    if (remainingMs() <= 0 && state.phase === "ready") { wipe(); setPhase("expired", "This card has expired. Ask the agent for a new card.", true); return; }
    if (state.countdown) state.countdown.textContent = fmt(remainingMs());
  }

  function render() {
    root.replaceChildren();
    var main = el("main");
    root.appendChild(main);
    var v = state.view;
    if (state.phase === "waiting") { main.appendChild(el("p", "muted", "Waiting for the vault card...")); return; }
    if (state.phase === "opening") { main.appendChild(el("p", "muted", "Opening the card...")); return; }
    if (state.phase === "saved") {
      main.appendChild(el("h1", "", "Saved to the vault"));
      var dl0 = el("dl"); main.appendChild(dl0);
      row(dl0, "Entry", state.saved.label);
      row(dl0, "Saved", state.saved.at);
      main.appendChild(el("p", "muted", "The value was sent straight to the vault. It is not shown again and the agent never sees it."));
      return;
    }
    if (state.phase === "cancelled") { main.appendChild(el("h1", "", "Cancelled")); main.appendChild(el("p", "muted", "Nothing was stored.")); return; }
    if (state.phase === "unavailable") {
      main.appendChild(el("h1", "", "Vault storage unavailable"));
      main.appendChild(el("p", "note err", state.note));
      return;
    }
    if (state.phase === "error" || state.phase === "expired") {
      main.appendChild(el("h1", "", state.phase === "expired" ? "Card expired" : "Card unavailable"));
      main.appendChild(el("p", "note err", state.note));
      main.appendChild(el("p", "muted", "You can also use the link the vault sent you on Telegram, if it is still valid."));
      return;
    }
    // ready / saving
    var isCookie = v.kind === "cookie";
    main.appendChild(el("h1", "", (v.reentry ? "Re-enter credential for " : "Enter credential for ") + v.site));
    var dl = el("dl"); main.appendChild(dl);
    row(dl, "Site", v.site);
    row(dl, "Kind", v.kind);
    if (v.account) row(dl, "Account", v.account);
    if (v.purpose) row(dl, "Purpose", v.purpose);
    row(dl, "Requested by", v.client_name ? v.client_name + " (" + v.client_id + ")" : v.client_id);
    row(dl, "Reason", v.reason || "(none)");
    dl.appendChild(el("dt", "", "Expires in"));
    var cd = el("dd", "", fmt(remainingMs())); dl.appendChild(cd); state.countdown = cd;

    state.account = null; state.purpose = null;
    if (!v.reentry && !v.account) {
      main.appendChild(el("label", "", "Account (username or email)"));
      var acc = el("input"); acc.type = "text"; acc.maxLength = 254; acc.autocomplete = "off"; acc.spellcheck = false;
      acc.setAttribute("autocapitalize", "off"); acc.name = "vault-card-account"; main.appendChild(acc); state.account = acc;
    }
    if (!v.reentry && !v.purpose) {
      main.appendChild(el("label", "", "Purpose tag (optional)"));
      var pur = el("input"); pur.type = "text"; pur.maxLength = 64; pur.autocomplete = "off"; pur.spellcheck = false;
      pur.name = "vault-card-purpose"; main.appendChild(pur); state.purpose = pur;
    }

    var field;
    if (isCookie) {
      main.appendChild(el("label", "", "Cookies"));
      main.appendChild(el("p", "muted", "Paste this account's cookies for the site: a Cookie header, a JSON export or a Netscape cookies.txt."));
      field = el("textarea"); field.maxLength = 131072;
    } else {
      main.appendChild(el("label", "", "Secret"));
      field = el("input"); field.type = "password"; field.maxLength = 4096;
    }
    field.id = "vault-card-secret"; field.name = "vault-card-value";
    field.autocomplete = "new-password"; field.spellcheck = false;
    field.setAttribute("autocapitalize", "off"); field.setAttribute("autocorrect", "off");
    field.setAttribute("data-lpignore", "true"); field.setAttribute("data-1p-ignore", "true"); field.setAttribute("data-bwignore", "true");
    field.disabled = state.phase === "saving";
    main.appendChild(field); state.input = field;

    var r = el("div", "row"); main.appendChild(r);
    var save = el("button", "primary", "Save"); save.type = "button"; save.disabled = state.phase === "saving";
    var cancel = el("button", "", "Cancel"); cancel.type = "button"; cancel.disabled = state.phase === "saving";
    save.addEventListener("click", function (ev) { if (ev.isTrusted) doSave(); });
    cancel.addEventListener("click", function (ev) { if (ev.isTrusted) doCancel(); });
    r.appendChild(save); r.appendChild(cancel);
    if (!isCookie) {
      var show = el("button", "", "Show"); show.type = "button";
      show.addEventListener("click", function (ev) {
        if (!ev.isTrusted) return;
        field.type = field.type === "password" ? "text" : "password";
        show.textContent = field.type === "password" ? "Show" : "Hide";
      });
      r.appendChild(show);
    }
    if (state.note) main.appendChild(el("p", "note" + (state.noteIsError ? " err" : ""), state.note));
    main.appendChild(el("p", "muted", "Goes straight to the vault. The chat, the agent and the model never receive it."));
  }

  function tellHost(text) {
    return request("ui/message", { role: "user", content: { type: "text", text: text } }).catch(function () { return null; });
  }

  function redeem(body) {
    var payload = JSON.stringify(body);
    return fetch(state.redeemUrl, {
      method: "POST", mode: "cors", credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer",
      headers: { "content-type": "application/json", "x-echo-vault-card": "chat-redeem" }, body: payload
    }).then(function (res) { return res.json().catch(function () { return { ok: false, error: "bad_response", message: "Unexpected answer from the vault.", retryable: false }; }); });
  }

  function doSave() {
    if (state.phase !== "ready" || state.busy || !state.input) return;
    var value = state.input.value;
    if (!value) { setPhase("ready", "Enter a value first.", true); return; }
    if (state.account && !state.account.value.trim()) { setPhase("ready", "Enter the account.", true); return; }
    var body = { card_id: state.cardId, cap: state.cap, verifier: state.verifier, secret: value };
    if (state.account) body.account = state.account.value.trim();
    if (state.purpose && state.purpose.value.trim()) body.purpose = state.purpose.value.trim();
    value = null;
    state.input.value = "";        // out of the DOM before the request is sent
    state.busy = true;
    state.phase = "saving"; render();
    var sent = redeem(body);
    body.secret = "";              // drop our reference; JavaScript cannot zero a string's memory
    body = null;
    sent.then(function (res) {
      state.busy = false;
      if (res && res.ok && res.entry) {
        var id = state.cardId;
        wipe();
        state.saved = { label: String(res.entry.label), at: new Date(res.saved_at || Date.now()).toLocaleString() };
        setPhase("saved");
        tellHost("ECHO Vault card " + id + ": the owner saved the credential. It is stored; use it with entry_use.");
      } else if (res && res.error === "vault_unavailable") {
        wipe();
        setPhase("unavailable", "Vault could not confirm the save. Both screens use the same storage. Ask the assistant to check card status before trying again.", true);
      } else if (res && res.retryable && state.cap) {
        setPhase("ready", fixedNote(res.message) || "The vault did not accept that. Type it again.", true);
      } else {
        wipe();
        setPhase("error", fixedNote(res && res.message) || "The vault did not accept this card.", true);
      }
    }).catch(function () {
      state.busy = false;
      wipe();
      setPhase("error", "Could not reach the vault from this chat. Use the Telegram link instead.", true);
    });
  }

  function doCancel() {
    if (state.phase !== "ready" || state.busy) return;
    var id = state.cardId;
    var body = { card_id: id, cap: state.cap, verifier: state.verifier, cancel: true };
    wipe();
    redeem(body).catch(function () { return null; }).then(function () {
      setPhase("cancelled");
      tellHost("ECHO Vault card " + id + ": the owner cancelled the card. Nothing was stored.");
    });
  }

  function open(cardId) {
    state.cardId = cardId;
    state.verifier = makeVerifier();
    setPhase("opening");
    challengeOf(state.verifier).then(function (challenge) {
      return request("tools/call", { name: "entry_card_open", arguments: { card_id: cardId, challenge: challenge } });
    }).then(function (res) {
      var sc = res && res.structuredContent;
      var data = sc && sc.data;
      if (sc && sc.error === "vault_unavailable") {
        wipe();
        setPhase("unavailable", "Wait for storage to recover before entering a value on either screen. Reopen this card to check again.", true);
        return;
      }
      var meta = res && res._meta && res._meta[META_KEY];
      if (!res || res.isError || !sc || sc.ok === false || !data || !meta || !CAP_RE.test(String(meta.cap))) {
        var why = sc && typeof sc.error === "string" ? " (" + sc.error.slice(0, 60) + ")" : "";
        wipe();
        setPhase("error", "The card could not be opened" + why + ". If your chat app does not pass tool metadata to cards, use the Telegram link.", true);
        return;
      }
      state.cap = String(meta.cap);
      state.redeemUrl = String(meta.redeem_url);
      state.view = data;
      state.expiresMs = Math.min(Date.parse(data.expires_at), Date.parse(meta.cap_expires_at));
      state.timer = setInterval(tick, 1000);
      setPhase("ready");
    }).catch(function () {
      wipe();
      setPhase("error", "The card could not be opened. Use the Telegram link instead.", true);
    });
  }

  function onToolResult(params) {
    if (state.cardId) return;
    var sc = params && params.structuredContent;
    var data = sc && sc.data;
    if (!sc || sc.ok === false || !data || typeof data.card_id !== "string" || !CARD_RE.test(data.card_id)) {
      setPhase("error", "The agent's request did not create a card.", true);
      return;
    }
    open(data.card_id);
  }

  window.addEventListener("message", function (ev) {
    if (ev.source !== window.parent) return;
    var m = ev.data;
    if (!m || m.jsonrpc !== "2.0") return;
    if (m.method === undefined && m.id !== undefined) {
      var p = pending[m.id];
      if (p) { delete pending[m.id]; if (m.error) p.reject(m.error); else p.resolve(m.result); }
      return;
    }
    if (m.method === "ui/notifications/tool-result") onToolResult(m.params);
    else if (m.method === "ui/resource-teardown") { wipe(); if (m.id !== undefined) post({ jsonrpc: "2.0", id: m.id, result: {} }); }
  });

  if (typeof ResizeObserver === "function") {
    new ResizeObserver(function () {
      notify("ui/notifications/size-changed", { width: Math.ceil(document.body.scrollWidth), height: Math.ceil(document.body.scrollHeight) });
    }).observe(document.body);
  }
  render();
  request("ui/initialize", { appInfo: { name: "echo-vault-entry-card", version: "1.0.0" }, appCapabilities: {}, protocolVersion: "2026-01-26" })
    .then(function () { notify("ui/notifications/initialized"); })
    .catch(function () { setPhase("error", "This chat app did not start the card. Use the Telegram link instead.", true); });
})();`;

const sha256B64 = (v: string): string => createHash("sha256").update(v, "utf8").digest("base64");
export const WIDGET_SCRIPT = SCRIPT;
export const WIDGET_STYLE = STYLE;
export const WIDGET_SCRIPT_HASH = sha256B64(SCRIPT);
export const WIDGET_STYLE_HASH = sha256B64(STYLE);

/** `https://host[:port]` of the vault, or null when ECHO_VAULT_PUBLIC_URL is unset or invalid. */
export function vaultConnectOrigin(env: NodeJS.ProcessEnv = process.env): string | null {
  try {
    const u = new URL(env.ECHO_VAULT_PUBLIC_URL?.trim() ?? "");
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (u.username || u.password || !(u.protocol === "https:" || (u.protocol === "http:" && local))) return null;
    return u.origin;
  } catch {
    return null;
  }
}

/** The CSP placed in the page's <meta>. Exported so tests can assert on it. */
export function widgetCsp(connectOrigin: string | null): string {
  return [
    "default-src 'none'",
    `script-src 'sha256-${WIDGET_SCRIPT_HASH}'`,
    `style-src 'sha256-${WIDGET_STYLE_HASH}'`,
    `connect-src ${connectOrigin ?? "'none'"}`,
    "img-src 'none'",
    "font-src 'none'",
    "media-src 'none'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
}

export function renderCardWidgetHtml(connectOrigin: string | null): string {
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
    `<meta http-equiv="Content-Security-Policy" content="${widgetCsp(connectOrigin)}">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">` +
    `<title>ECHO Vault credential card</title><style>${STYLE}</style></head>` +
    `<body><div id="root" role="region" aria-label="ECHO Vault credential card"></div>` +
    `<noscript>This card needs JavaScript. Use the link the vault sent you on Telegram.</noscript>` +
    `<script>${SCRIPT}</script></body></html>`
  );
}

export interface UiResourceListing {
  uri: string;
  name: string;
  title: string;
  description: string;
  mimeType: string;
}

export const CARD_WIDGET_LISTING: UiResourceListing = {
  uri: CARD_WIDGET_URI,
  name: "entry-card",
  title: "ECHO Vault credential card",
  description: "In-chat card where the owner types a credential. The value goes straight to the vault, never through the chat.",
  mimeType: CARD_WIDGET_MIME,
};

/** `resources/read` contents for the card widget. `_meta.ui.csp.connectDomains` is the vault origin only. */
export function readCardWidget(env: NodeJS.ProcessEnv = process.env) {
  const origin = vaultConnectOrigin(env);
  return {
    uri: CARD_WIDGET_URI,
    mimeType: CARD_WIDGET_MIME,
    text: renderCardWidgetHtml(origin),
    _meta: {
      ui: {
        csp: { connectDomains: origin ? [origin] : [], resourceDomains: [], frameDomains: [], baseUriDomains: [] },
        permissions: {},
        prefersBorder: true,
      },
    },
  };
}
