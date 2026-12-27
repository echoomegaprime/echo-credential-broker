// library-first: fleet lib_search → no hits for any helper used here (2026-12-06)
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { after, before, describe, it } from "node:test";
import type { Sql } from "../../db.ts";
import { FakeVaultBackend } from "../backend.ts";
import { handleMcpRequest } from "../mcp.ts";
import { handleCardRequest } from "./card-pages.ts";
import { CARD_TTL_MS, MemoryCardStore, MemoryEntryStore, SqlCardStore, SqlEntryStore, requestCard, secretFingerprint, type CardsDeps } from "./cards.ts";
import { CHAT_CAP_TTL_MS, CHAT_CARD_META_KEY, MAX_REDEEM_ATTEMPTS, MemoryCardCapStore, SqlCardCapStore, openChatCard, s256, type ChatCardDeps } from "./chat-card.ts";
import { handleChatCardRedeem, widgetOriginAllowed } from "./chat-card-http.ts";
import {
  CARD_WIDGET_URI,
  WIDGET_SCRIPT,
  WIDGET_STYLE,
  WIDGET_SCRIPT_HASH,
  WIDGET_STYLE_HASH,
  readCardWidget,
  renderCardWidgetHtml,
  widgetCsp,
} from "./chat-card-widget.ts";
import type { ClientIdentity } from "./contracts.ts";
import { APP_ONLY_TOOLS, listTools, type GatewayDeps } from "./gateway.ts";
import { Ledger, MemoryLedgerStore } from "./ledger.ts";
import { TRANSCRIPT_SECRET, runTelegramFlow } from "./telegram-transcript.ts";
import { MemoryRateLimitStore, setDefaultRateLimitStore } from "./rate-limit-store.ts";

setDefaultRateLimitStore(new MemoryRateLimitStore());

const ORIGIN = "https://vault.example.test";
const ENV: NodeJS.ProcessEnv = {
  TELEGRAM_BOT_TOKEN: "123456789:AAH_TESTONLY_bot_token_do_not_use_0123456789",
  ECHO_VAULT_APPROVER_TELEGRAM_ID: "424242",
  ECHO_VAULT_PUBLIC_URL: ORIGIN,
};
// Deliberately not provider-shaped, so pattern redaction cannot hide a leak.
const SECRET = "chat card typed value 7731 horizon";
const SECRET_2 = "second typed value 4410 meridian";
const COOKIE_SECRET = "sessionid=zk39dd0aa77f1ce0b2e4; csrftoken=qq98xx12ab34cd56ef78";
const ALL = [SECRET, SECRET_2];
const CLAUDE: ClientIdentity = { client_id: "oc_claude_chat", name: "Claude", kind: "oauth", scopes: ["vault.read", "vault.write"] };
const OTHER: ClientIdentity = { client_id: "oc_other_chat", name: "Other", kind: "oauth", scopes: ["vault.read", "vault.write"] };
const READER: ClientIdentity = { client_id: "oc_reader_chat", name: "Reader", kind: "oauth", scopes: ["vault.read"] };

// ---- captured process output (logs) for the whole file
const captured: string[] = [];
const restores: Array<() => void> = [];
before(() => {
  for (const stream of [process.stdout, process.stderr]) {
    const orig = stream.write.bind(stream);
    const isErr = stream === process.stderr;
    stream.write = ((chunk: unknown, enc?: unknown, cb?: unknown) => {
      captured.push(typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("latin1"));
      return isErr ? true : orig(chunk as never, enc as never, cb as never);
    }) as typeof stream.write;
    restores.push(() => {
      stream.write = orig as typeof stream.write;
    });
  }
});
after(() => {
  for (const r of restores) r();
  const out = captured.join("\n");
  for (const s of ALL) assert.equal(out.includes(s), false, "a typed value reached process output");
});

interface TgCall {
  body: Record<string, any>;
}

function makeWorld(env: NodeJS.ProcessEnv = ENV) {
  const tg: TgCall[] = [];
  const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    tg.push({ body: JSON.parse(String(init?.body ?? "{}")) });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
  }) as typeof fetch;
  const backend = new FakeVaultBackend();
  const ledgerStore = new MemoryLedgerStore();
  const ledger = new Ledger({ store: ledgerStore });
  const ledgerInputs: unknown[] = [];
  const clock = { t: Date.parse("2026-12-06T12:00:00.000Z") };
  const entries = new MemoryEntryStore();
  const cards = new MemoryCardStore();
  const caps = new MemoryCardCapStore();
  const cardsDeps: CardsDeps = {
    entries,
    cards,
    backend,
    ledger: async (input) => {
      ledgerInputs.push(JSON.parse(JSON.stringify(input)));
      return ledger.append(input);
    },
    fetch: fetchImpl,
    env,
    now: () => clock.t,
  };
  const chat: ChatCardDeps = { ...cardsDeps, caps };
  const gw: GatewayDeps = {
    ledger: async (input) => {
      ledgerInputs.push(JSON.parse(JSON.stringify(input)));
      return ledger.append(input);
    },
    rules: [],
    cards: cardsDeps,
    caps,
    env,
    now: () => clock.t,
  };
  const seen: unknown[] = []; // every MCP response and HTTP body a caller could observe
  const rpc = async (who: ClientIdentity, method: string, params: unknown = {}): Promise<any> => {
    const res = (await handleMcpRequest({ jsonrpc: "2.0", id: 1, method, params }, who, gw)) as any;
    seen.push(res);
    return res;
  };
  const tool = async (who: ClientIdentity, name: string, args: unknown = {}): Promise<any> => (await rpc(who, "tools/call", { name, arguments: args })).result;

  const verifier = () => randomBytes(32).toString("base64url");
  const challenge = (v: string) => createHash("sha256").update(v, "ascii").digest("base64url");

  /** The model asks for a card; the host renders the widget; the widget opens it with its own verifier. */
  const requestAndOpen = async (who: ClientIdentity = CLAUDE, args: Record<string, unknown> = {}) => {
    const asked = await tool(who, "entry_request_card", { site: "github.com", account: "echo-bot", kind: "api_key", reason: "need the bot key", ...args });
    assert.equal(asked.structuredContent.ok, true, JSON.stringify(asked));
    const cardId = asked.structuredContent.data.card_id as string;
    const v = verifier();
    const opened = await tool(who, "entry_card_open", { card_id: cardId, challenge: challenge(v) });
    return { asked, cardId, v, opened, cap: opened._meta?.[CHAT_CARD_META_KEY]?.cap as string | undefined };
  };

  const redeem = async (body: Record<string, unknown>, headers: Record<string, string> = {}): Promise<{ status: number; json: any; res: Response }> => {
    const res = await handleChatCardRedeem(
      new Request(`${ORIGIN}/api/card/redeem`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-echo-vault-card": "chat-redeem", origin: "https://abc123.claudemcpcontent.com", ...headers },
        body: JSON.stringify(body),
      }),
      chat,
    );
    const text = await res.text();
    seen.push(text);
    return { status: res.status, json: JSON.parse(text), res };
  };

  const telegramToken = (): string => {
    const text = String([...tg].reverse().find((c) => /\/card\//.test(String(c.body.text)))?.body.text);
    const m = /\/card\/([A-Za-z0-9_-]{43})/.exec(text);
    assert.ok(m, "no Telegram card link");
    return m[1];
  };

  /**
   * Everything derived from a typed value that must NOT appear on the in-chat path: sha256 (hex, base64, base64url),
   * the repo's own fingerprint, and the decimal length next to a label or key.
   */
  const derived = (v: string): string[] => {
    const h = createHash("sha256").update(v);
    const n = v.length;
    return [
      h.copy().digest("hex"),
      h.copy().digest("base64"),
      h.copy().digest("base64url"),
      secretFingerprint(v),
      `${n} characters`,
      `"secret_length":${n}`,
      `"length":${n}`,
      `"secret_length": ${n}`,
    ];
  };
  const leakScan = async (secrets: string[] = ALL) => {
    const hay: Record<string, string> = {
      "mcp responses and http bodies": JSON.stringify(seen),
      "process output": captured.join("\n"),
      "ledger rows": JSON.stringify(await ledgerStore.scanAscending(0, 1000)),
      "ledger inputs": JSON.stringify(ledgerInputs),
      "card rows": JSON.stringify(cards.dumpForTests()),
      "capability rows": JSON.stringify(caps.dumpForTests()),
      "telegram payloads": JSON.stringify(tg),
    };
    // The entry row is the existing metadata store (it keeps fingerprint and length by design, see the PR notes);
    // it must still never hold the value itself.
    const entryRows = JSON.stringify(entries.dumpForTests());
    for (const s of secrets) {
      assert.ok(!entryRows.includes(s) && !entryRows.includes(Buffer.from(s).toString("base64")), "typed value found in entry rows");
    }
    for (const [where, text] of Object.entries(hay)) {
      for (const s of secrets) {
        assert.ok(!text.includes(s), `typed value found in ${where}`);
        assert.ok(!text.includes(Buffer.from(s).toString("base64")), `base64 typed value found in ${where}`);
        for (const d of derived(s)) assert.ok(!text.includes(d), `value-derived material (${d.length > 12 ? d.slice(0, 8) + "..." : d}) found in ${where}`);
      }
    }
    // No fingerprint / length key is ever returned on this path.
    const wire = JSON.stringify(seen) + hay["ledger rows"] + hay["ledger inputs"] + hay["process output"];
    assert.ok(!/"fingerprint"|"secret_length"|fingerprint=|secret_length=/.test(wire), "a fingerprint or length key was recorded or returned");
  };
  return { tg, backend, ledgerStore, ledgerInputs, clock, entries, cards, caps, cardsDeps, chat, gw, seen, rpc, tool, verifier, challenge, requestAndOpen, redeem, telegramToken, leakScan };
}

type World = ReturnType<typeof makeWorld>;
const secretInVault = async (w: World, entryId: string) => (await w.backend.get(`echo_vault_entry_${entryId}`, "entry", "test")).secret;

// ------------------------------------------------------------------ tool surface

describe("in-chat card: tool surface and MCP Apps declaration", () => {
  it("declares the ui:// resource on the card tools, app-only visibility on entry_card_open, and nothing else", () => {
    const byName = new Map(listTools().map((t) => [t.name, t]));
    assert.equal(byName.get("entry_request_card")?._meta?.ui.resourceUri, CARD_WIDGET_URI);
    assert.equal(byName.get("entry_add_card")?._meta?.ui.resourceUri, CARD_WIDGET_URI);
    assert.equal(byName.get("entry_request_card")?._meta?.ui.visibility, undefined, "the model may call entry_request_card");
    assert.deepEqual(byName.get("entry_card_open")?._meta?.ui.visibility, ["app"]);
    assert.ok(APP_ONLY_TOOLS.has("entry_card_open") && APP_ONLY_TOOLS.size === 1);
    for (const t of listTools()) {
      if (!["entry_request_card", "entry_add_card", "entry_card_open"].includes(t.name)) assert.equal(t._meta, undefined, `${t.name} must not declare UI`);
    }
    // No tool, anywhere, takes or returns a secret value.
    for (const t of listTools()) {
      const props = Object.keys((t.inputSchema.properties ?? {}) as object);
      assert.ok(!props.some((p) => /^(secret|value|password|cookies|verifier|cap)$/i.test(p)), `${t.name} takes a secret-like argument`);
    }
  });

  it("initialize advertises the extension; resources/list and resources/read serve the card with a vault-only connect domain", async () => {
    const w = makeWorld();
    const init = await w.rpc(CLAUDE, "initialize", { protocolVersion: "2025-06-18" });
    assert.ok(init.result.capabilities.extensions["io.modelcontextprotocol/ui"]);
    assert.ok(init.result.capabilities.tools);
    const list = await w.rpc(CLAUDE, "resources/list");
    assert.equal(list.result.resources[0].uri, CARD_WIDGET_URI);
    assert.equal(list.result.resources[0].mimeType, "text/html;profile=mcp-app");
    const read = await w.rpc(CLAUDE, "resources/read", { uri: CARD_WIDGET_URI });
    const c = read.result.contents[0];
    assert.equal(c.uri, CARD_WIDGET_URI);
    assert.equal(c.mimeType, "text/html;profile=mcp-app");
    assert.deepEqual(c._meta.ui.csp.connectDomains, [ORIGIN]);
    assert.deepEqual(c._meta.ui.csp.resourceDomains, []);
    assert.deepEqual(c._meta.ui.csp.frameDomains, []);
    assert.deepEqual(c._meta.ui.permissions, {});
    assert.equal((await w.rpc(CLAUDE, "resources/read", { uri: "ui://echo-vault/other" })).error.code, -32002);
  });

  it("entry_request_card keeps its result: non-secret fields only, no capability, no URL token", async () => {
    const w = makeWorld();
    const asked = await w.tool(CLAUDE, "entry_request_card", { site: "github.com", account: "echo-bot", kind: "api_key", reason: "need the bot key" });
    assert.equal(asked._meta, undefined, "the request result carries no capability");
    const data = asked.structuredContent.data;
    assert.deepEqual(Object.keys(data).sort(), ["card_id", "expires_at", "next", "status"], "exactly the keys the Telegram-only tool returned");
    assert.equal(data.status, "pending");
    assert.equal(data.next, "The owner received a single-use link. Poll entry_card_status; when it is completed, use the entry with entry_use.");
    const text = JSON.stringify(asked);
    assert.ok(!text.includes(w.telegramToken()), "the Telegram URL token is not in the result");
    assert.ok(asked.content[0].text.includes(data.card_id));
  });

  it("entry_add_card needs no reason, shares the request path and result shape", async () => {
    const w = makeWorld();
    const r = await w.tool(CLAUDE, "entry_add_card", { site: "stripe.com", kind: "api_key" });
    assert.equal(r.structuredContent.ok, true, JSON.stringify(r));
    assert.match(r.structuredContent.data.card_id, /^vc_[0-9a-f]{32}$/);
    const card = await w.cards.get(r.structuredContent.data.card_id);
    assert.match(card!.reason, /owner asked to add/i);
    const rows = await w.ledgerStore.scanAscending(0, 100);
    assert.ok(rows.some((x) => x.capability === "vault.card.request"));
  });

  it("a read-only client cannot request or open a card", async () => {
    const w = makeWorld();
    for (const name of ["entry_request_card", "entry_card_open"]) {
      const r = await w.tool(READER, name, { site: "github.com", kind: "api_key", reason: "x", card_id: "vc_" + "0".repeat(32), challenge: "A".repeat(43) });
      assert.equal(r.structuredContent.ok, false, name);
    }
  });
});

describe("shared card storage outage", () => {
  it("checks the gateway before issuing a card and never sends a dead link", async () => {
    const w = makeWorld();
    const queries: string[] = [];
    w.backend.search = async (q) => { queries.push(q); throw new Error("untrusted upstream response"); };
    const r = await w.tool(CLAUDE, "entry_request_card", { site: "github.com", account: "bot", kind: "api_key", reason: "owner request" });
    assert.equal(r.structuredContent.error, "vault_unavailable");
    assert.deepEqual(queries, ["echo_card_storage_healthcheck"]);
    assert.equal(w.tg.length, 0);
    assert.equal((await w.cards.countOpen(CLAUDE.client_id, new Date(w.clock.t).toISOString())), 0);
    assert.ok(!JSON.stringify(r).includes("untrusted upstream response"));
  });

  it("does not offer either input during an outage and the same pending card works after recovery", async () => {
    const w = makeWorld();
    const { cardId } = await w.requestAndOpen();
    const token = w.telegramToken();
    const page = () => handleCardRequest(new Request(ORIGIN + "/card/" + token), token, w.cardsDeps);
    const healthy = w.backend.search.bind(w.backend);
    w.backend.search = async () => { throw new Error("untrusted upstream response"); };
    const res = await page();
    assert.equal(res.status, 503);
    const html = await res.text();
    assert.match(html, /storage is temporarily unavailable/i);
    assert.doesNotMatch(html, /<form|untrusted upstream response/i);
    const v = w.verifier();
    const open = () => w.tool(CLAUDE, "entry_card_open", { card_id: cardId, challenge: w.challenge(v) });
    const refused = await open();
    assert.equal(refused.structuredContent.error, "vault_unavailable");
    assert.equal(refused._meta?.[CHAT_CARD_META_KEY], undefined);
    w.backend.search = healthy;
    assert.equal((await page()).status, 200);
    const cap = (await open())._meta[CHAT_CARD_META_KEY].cap;
    assert.equal((await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET })).status, 200);
    assert.equal((await page()).status, 410);
  });

  it("requires a positive write receipt and never automatically resends a value", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen();
    let calls = 0;
    w.backend.put = async () => {
      calls++;
      return { stored: false, service: "test", version: 0, key_fingerprint: "" };
    };
    const res = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET });
    assert.equal(res.status, 503);
    assert.equal(res.json.error, "vault_unavailable");
    assert.match(res.json.message, /could not confirm/i);
    assert.equal((await w.entries.list({})).length, 0);
    assert.equal((await w.cards.get(cardId))?.status, "pending");
    assert.equal(calls, 1);
    const token = w.telegramToken();
    const page = await handleCardRequest(new Request(ORIGIN + "/card/" + token, {
      method: "POST", body: new URLSearchParams({ secret: SECRET }),
    }), token, w.cardsDeps);
    assert.equal(page.status, 503);
    const html = await page.text();
    assert.match(html, /could not confirm/i);
    assert.doesNotMatch(html, /<form/i);
    assert.ok(!html.includes(SECRET));
    assert.equal(calls, 2);
  });
});

// ------------------------------------------------------------------ the main property

describe("in-chat card: the typed value never reaches the model, a tool, a log or the audit trail", () => {
  it("open returns the capability in _meta only; redeem stores the value; nothing observable carries it", async () => {
    const w = makeWorld();
    const { cardId, v, opened, cap } = await w.requestAndOpen();
    assert.ok(cap && /^[A-Za-z0-9_-]{43}$/.test(cap));
    const meta = opened._meta[CHAT_CARD_META_KEY];
    assert.equal(meta.redeem_url, `${ORIGIN}/api/card/redeem`);
    // The capability is not in what a model reads or in the UI data.
    assert.ok(!JSON.stringify(opened.content).includes(cap), "cap in content text");
    assert.ok(!JSON.stringify(opened.structuredContent).includes(cap), "cap in structuredContent");
    assert.equal(opened.structuredContent.data.site, "github.com");
    assert.equal(opened.structuredContent.data.reason, "need the bot key");

    const done = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET });
    assert.equal(done.status, 200, JSON.stringify(done.json));
    assert.equal(done.json.entry.label, "github.com — echo-bot — general");
    assert.deepEqual(Object.keys(done.json).sort(), ["entry", "ok", "reentry", "saved_at"]);
    assert.deepEqual(Object.keys(done.json.entry).sort(), ["account", "id", "is_default", "kind", "label", "purpose", "site"]);
    assert.match(done.json.saved_at, /^\d{4}-\d\d-\d\dT/);
    assert.equal(await secretInVault(w, done.json.entry.id), SECRET);

    const status = await w.tool(CLAUDE, "entry_card_status", { card_id: cardId });
    assert.equal(status.structuredContent.data.status, "completed");
    const rows = await w.ledgerStore.scanAscending(0, 100);
    const created = rows.find((r) => r.capability === "vault.entry.create");
    assert.ok(created && created.task === "in-chat card");
    assert.ok(rows.some((r) => r.capability === "vault.card.open"));
    assert.ok(!JSON.stringify(rows).includes(cap!) && !JSON.stringify(rows).includes(v), "cap or verifier in the ledger");
    await w.leakScan();
    assert.ok(!captured.join("\n").includes(cap!), "capability in logs");
    assert.ok(!captured.join("\n").includes(v), "verifier in logs");
  });

  it("a cookie card takes the paste through the same path", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen(CLAUDE, { site: "example.com", account: "svc", kind: "cookie" });
    const done = await w.redeem({ card_id: cardId, cap, verifier: v, secret: COOKIE_SECRET });
    assert.equal(done.status, 200, JSON.stringify(done.json));
    assert.equal(done.json.cookies, undefined, "no cookie counts (derived from the value) are returned");
    await w.leakScan([COOKIE_SECRET, "zk39dd0aa77f1ce0b2e4", "qq98xx12ab34cd56ef78"]);
  });

  it("a new card without a preset account takes account and purpose from the widget", async () => {
    const w = makeWorld();
    const asked = await w.tool(CLAUDE, "entry_add_card", { site: "example.org", kind: "password" });
    const cardId = asked.structuredContent.data.card_id;
    const v = w.verifier();
    const opened = await w.tool(CLAUDE, "entry_card_open", { card_id: cardId, challenge: w.challenge(v) });
    assert.equal(opened.structuredContent.data.account, null);
    const done = await w.redeem({ card_id: cardId, cap: opened._meta[CHAT_CARD_META_KEY].cap, verifier: v, secret: SECRET, account: "bob@example.org", purpose: "personal" });
    assert.equal(done.status, 200, JSON.stringify(done.json));
    assert.equal(done.json.entry.account, "bob@example.org");
    assert.equal(done.json.entry.purpose, "personal");
    await w.leakScan();
  });
});

// ------------------------------------------------------------------ capability: single use, bound, expiring

describe("in-chat card: the capability", () => {
  it("is single use: a second submit is refused and the stored value is unchanged", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen();
    const first = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET });
    assert.equal(first.status, 200);
    const again = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET_2 });
    assert.equal(again.status, 410);
    assert.equal(again.json.error, "capability_spent");
    assert.equal(await secretInVault(w, first.json.entry.id), SECRET);
    await w.leakScan();
  });

  it("is bound to its card: a capability for card A does not open card B", async () => {
    const w = makeWorld();
    const a = await w.requestAndOpen(CLAUDE, { account: "one" });
    const b = await w.requestAndOpen(CLAUDE, { account: "two" });
    const cross = await w.redeem({ card_id: b.cardId, cap: a.cap, verifier: a.v, secret: SECRET });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, "invalid_capability");
    assert.equal((await w.entries.list({})).length, 0);
  });

  it("needs the verifier: a host or model that saw the capability still cannot redeem it", async () => {
    const w = makeWorld();
    const { cardId, cap, v } = await w.requestAndOpen();
    for (const verifier of [undefined, w.verifier(), "A".repeat(43)]) {
      const r = await w.redeem({ card_id: cardId, cap, ...(verifier ? { verifier } : {}), secret: SECRET_2 });
      assert.equal(r.status, 403, String(verifier));
      assert.equal(r.json.error, "invalid_capability");
    }
    assert.equal((await w.entries.list({})).length, 0, "nothing was stored by a verifier-less redeem");
    assert.equal((await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET })).status, 200);
  });

  it("wrong capability, wrong shape, unknown card all answer the same fixed refusal", async () => {
    const w = makeWorld();
    const { cardId, v } = await w.requestAndOpen();
    const answers = new Set<string>();
    for (const body of [
      { card_id: cardId, cap: randomBytes(32).toString("base64url"), verifier: v, secret: SECRET },
      { card_id: cardId, cap: "short", verifier: v, secret: SECRET },
      { card_id: "vc_" + "f".repeat(32), cap: randomBytes(32).toString("base64url"), verifier: v, secret: SECRET },
      { card_id: 7, cap: 7, verifier: 7, secret: SECRET },
    ]) {
      const r = await w.redeem(body as Record<string, unknown>);
      assert.equal(r.status, 403);
      answers.add(JSON.stringify(r.json));
    }
    assert.equal(answers.size, 1);
  });

  it("expires after 15 minutes, and never outlives its card", async () => {
    const w = makeWorld();
    const { cardId, v, cap, opened } = await w.requestAndOpen();
    const capExpiry = Date.parse(opened._meta[CHAT_CARD_META_KEY].cap_expires_at);
    assert.equal(capExpiry, w.clock.t + CHAT_CAP_TTL_MS);
    w.clock.t += CHAT_CAP_TTL_MS + 1000;
    const late = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET });
    assert.equal(late.status, 410);
    assert.equal(late.json.error, "capability_expired");
    // A re-open later in the card's life is capped by the card's own expiry.
    const v2 = w.verifier();
    w.clock.t += CARD_TTL_MS - CHAT_CAP_TTL_MS - 2000 - 5 * 60 * 1000; // 5 minutes before the card dies
    const reopened = await w.tool(CLAUDE, "entry_card_open", { card_id: cardId, challenge: w.challenge(v2) });
    const card = (await w.cards.get(cardId))!;
    assert.equal(Date.parse(reopened._meta[CHAT_CARD_META_KEY].cap_expires_at), Date.parse(card.expires_at));
    w.clock.t = Date.parse(card.expires_at) + 1;
    const dead = await w.redeem({ card_id: cardId, cap: reopened._meta[CHAT_CARD_META_KEY].cap, verifier: v2, secret: SECRET });
    assert.equal(dead.status, 410);
    assert.equal((await w.entries.list({})).length, 0);
  });

  it("a card opened in two places: only the latest widget can redeem", async () => {
    const w = makeWorld();
    const first = await w.requestAndOpen();
    const v2 = w.verifier();
    const second = await w.tool(CLAUDE, "entry_card_open", { card_id: first.cardId, challenge: w.challenge(v2) });
    const stale = await w.redeem({ card_id: first.cardId, cap: first.cap, verifier: first.v, secret: SECRET_2 });
    assert.equal(stale.status, 403);
    const fresh = await w.redeem({ card_id: first.cardId, cap: second._meta[CHAT_CARD_META_KEY].cap, verifier: v2, secret: SECRET });
    assert.equal(fresh.status, 200);
    assert.equal(await secretInVault(w, fresh.json.entry.id), SECRET);
  });

  it("only the requesting client can open a card", async () => {
    const w = makeWorld();
    const asked = await w.tool(CLAUDE, "entry_request_card", { site: "github.com", account: "x", kind: "api_key", reason: "r" });
    const open = await w.tool(OTHER, "entry_card_open", { card_id: asked.structuredContent.data.card_id, challenge: w.challenge(w.verifier()) });
    assert.equal(open.structuredContent.ok, false);
    assert.equal(open.structuredContent.error, "card_not_found");
    assert.equal(open._meta, undefined);
    const bad = await w.tool(CLAUDE, "entry_card_open", { card_id: asked.structuredContent.data.card_id, challenge: "not-a-challenge" });
    assert.equal(bad.structuredContent.error, "invalid_challenge");
  });

  it("a failed submission leaves it usable for a few tries, then burns it", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen();
    const short = await w.redeem({ card_id: cardId, cap, verifier: v, secret: "short" });
    assert.equal(short.status, 400);
    assert.equal(short.json.retryable, true);
    for (let i = 1; i < MAX_REDEEM_ATTEMPTS; i++) assert.equal((await w.redeem({ card_id: cardId, cap, verifier: v, secret: "short" })).status, 400);
    const burnt = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET });
    assert.equal(burnt.status, 429);
    assert.equal(burnt.json.error, "too_many_attempts");
    assert.equal((await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET })).status, 410);
  });

  it("cancel expires the card and stores nothing", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen();
    const c = await w.redeem({ card_id: cardId, cap, verifier: v, cancel: true });
    assert.deepEqual(c.json, { ok: true, cancelled: true });
    assert.equal((await w.tool(CLAUDE, "entry_card_status", { card_id: cardId })).structuredContent.data.status, "expired");
    assert.equal((await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET })).status, 410);
    assert.equal((await w.entries.list({})).length, 0);
  });

  it("the card is single use across both channels", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen();
    const token = w.telegramToken();
    // Telegram first, then the chat widget.
    const viaLink = await handleCardRequest(
      new Request(`${ORIGIN}/card/${token}`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", origin: "null", "sec-fetch-site": "same-origin" }, body: new URLSearchParams({ secret: SECRET }).toString() }),
      token,
      w.cardsDeps,
    );
    assert.equal(viaLink.status, 200);
    const late = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET_2 });
    assert.equal(late.status, 410);
    assert.equal((await w.entries.list({})).length, 1);
    assert.equal(await secretInVault(w, (await w.entries.list({}))[0].id), SECRET);
    // And the other way round.
    const b = await w.requestAndOpen(CLAUDE, { account: "second" });
    assert.equal((await w.redeem({ card_id: b.cardId, cap: b.cap, verifier: b.v, secret: SECRET_2 })).status, 200);
    const t2 = w.telegramToken();
    const dead = await handleCardRequest(new Request(`${ORIGIN}/card/${t2}`), t2, w.cardsDeps);
    assert.equal(dead.status, 410);
  });

  it("re-entry replaces only the secret of the same entry", async () => {
    const w = makeWorld();
    const first = await w.requestAndOpen();
    const entryId = (await w.redeem({ card_id: first.cardId, cap: first.cap, verifier: first.v, secret: SECRET })).json.entry.id;
    const again = await w.requestAndOpen(CLAUDE, { entry_id: entryId });
    const r = await w.redeem({ card_id: again.cardId, cap: again.cap, verifier: again.v, secret: SECRET_2 });
    assert.equal(r.json.reentry, true);
    assert.equal(r.json.entry.id, entryId);
    assert.equal(await secretInVault(w, entryId), SECRET_2);
    await w.leakScan();
  });
});

// ------------------------------------------------------------------ settings and hosts without UI

describe("in-chat card: delivery settings and hosts without UI support", () => {
  it("default (both): Telegram link is sent AND the chat card opens", async () => {
    const w = makeWorld();
    const { asked, cap } = await w.requestAndOpen();
    assert.equal(asked.structuredContent.data.delivery, undefined, "the default result is unchanged: no delivery key");
    assert.equal(w.tg.length, 1);
    assert.match(String(w.tg[0].body.text), /\/card\/[A-Za-z0-9_-]{43}/);
    assert.ok(cap);
  });

  it("chat only: no Telegram message at all, and the chat card works", async () => {
    const w = makeWorld({ ...ENV, ECHO_VAULT_CARD_DELIVERY: "chat" });
    const { asked, cardId, v, cap } = await w.requestAndOpen();
    assert.equal(asked.structuredContent.data.delivery, "chat");
    assert.equal(w.tg.length, 0);
    assert.equal((await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET })).status, 200);
  });

  it("chat only needs no Telegram configuration; both and telegram still fail closed without it", async () => {
    const noTg = { ECHO_VAULT_PUBLIC_URL: ORIGIN };
    const chat = makeWorld({ ...noTg, ECHO_VAULT_CARD_DELIVERY: "chat" });
    assert.equal((await chat.tool(CLAUDE, "entry_request_card", { site: "github.com", kind: "api_key", reason: "r" })).structuredContent.ok, true);
    for (const mode of ["both", "telegram"]) {
      const w = makeWorld({ ...noTg, ECHO_VAULT_CARD_DELIVERY: mode });
      const r = await w.tool(CLAUDE, "entry_request_card", { site: "github.com", kind: "api_key", reason: "r" });
      assert.equal(r.structuredContent.error, "approver_not_configured", mode);
    }
  });

  it("telegram only: the chat card refuses to open or redeem, the link works exactly as before", async () => {
    const w = makeWorld({ ...ENV, ECHO_VAULT_CARD_DELIVERY: "telegram" });
    const asked = await w.tool(CLAUDE, "entry_request_card", { site: "github.com", account: "echo-bot", kind: "api_key", reason: "r" });
    assert.equal(asked.structuredContent.data.delivery, undefined);
    const cardId = asked.structuredContent.data.card_id;
    const open = await w.tool(CLAUDE, "entry_card_open", { card_id: cardId, challenge: w.challenge(w.verifier()) });
    assert.equal(open.structuredContent.error, "chat_card_disabled");
    assert.equal(open._meta, undefined);
    const token = w.telegramToken();
    const res = await handleCardRequest(
      new Request(`${ORIGIN}/card/${token}`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", origin: "null", "sec-fetch-site": "same-origin" }, body: new URLSearchParams({ secret: SECRET }).toString() }),
      token,
      w.cardsDeps,
    );
    assert.equal(res.status, 200);
    assert.equal((await w.tool(CLAUDE, "entry_card_status", { card_id: cardId })).structuredContent.data.status, "completed");
    await w.leakScan();
  });

  it("an unknown setting value falls back to both", async () => {
    const w = makeWorld({ ...ENV, ECHO_VAULT_CARD_DELIVERY: "carrier-pigeon" });
    assert.equal((await w.tool(CLAUDE, "entry_request_card", { site: "github.com", kind: "api_key", reason: "r" })).structuredContent.data.delivery, undefined);
  });

  it("a host with no UI support (ignores _meta) still gets a working text result and the Telegram path", async () => {
    const w = makeWorld();
    // Such a host never calls entry_card_open; it reads content text and polls entry_card_status.
    const asked = await w.tool(CLAUDE, "entry_request_card", { site: "github.com", account: "echo-bot", kind: "api_key", reason: "r" });
    const parsed = JSON.parse(asked.content[0].text);
    assert.equal(parsed.ok, true);
    assert.match(parsed.data.card_id, /^vc_/);
    const token = w.telegramToken();
    const r = await handleCardRequest(
      new Request(`${ORIGIN}/card/${token}`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", origin: "null", "sec-fetch-site": "same-origin" }, body: new URLSearchParams({ secret: SECRET }).toString() }),
      token,
      w.cardsDeps,
    );
    assert.equal(r.status, 200);
    assert.equal((await w.tool(CLAUDE, "entry_card_status", { card_id: parsed.data.card_id })).structuredContent.data.status, "completed");
  });
});

// ------------------------------------------------------------------ HTTP route

describe("in-chat card: the redeem route", () => {
  it("preflight answers only for an allowed origin; responses are no-store with no credentials mode", async () => {
    const w = makeWorld();
    const pre = await handleChatCardRedeem(new Request(`${ORIGIN}/api/card/redeem`, { method: "OPTIONS", headers: { origin: "https://x.claudemcpcontent.com" } }), w.chat);
    assert.equal(pre.status, 204);
    assert.equal(pre.headers.get("access-control-allow-origin"), "https://x.claudemcpcontent.com");
    assert.match(pre.headers.get("access-control-allow-headers") ?? "", /x-echo-vault-card/);
    assert.equal(pre.headers.get("access-control-allow-credentials"), null);
    const http = await handleChatCardRedeem(new Request(`${ORIGIN}/api/card/redeem`, { method: "OPTIONS", headers: { origin: "http://evil.test" } }), w.chat);
    assert.equal(http.status, 403);
    assert.equal(http.headers.get("access-control-allow-origin"), null);
    const strict = makeWorld({ ...ENV, ECHO_VAULT_CARD_WIDGET_ORIGINS: "https://*.claudemcpcontent.com, null" });
    assert.equal(widgetOriginAllowed("https://a.claudemcpcontent.com", strict.chat.env), true);
    assert.equal(widgetOriginAllowed("null", strict.chat.env), true);
    assert.equal(widgetOriginAllowed("https://evil.test", strict.chat.env), false);
    assert.equal(widgetOriginAllowed("https://claudemcpcontent.com", strict.chat.env), false);
    assert.equal(widgetOriginAllowed("https://x.claudemcpcontent.com.evil.test", strict.chat.env), false);
    const post = await w.redeem({ card_id: "vc_" + "0".repeat(32) });
    assert.equal(post.res.headers.get("cache-control"), "no-store");
  });

  it("refuses a request without the JSON content type or the custom header, a disallowed origin, GET, and an oversize body", async () => {
    const w = makeWorld({ ...ENV, ECHO_VAULT_CARD_WIDGET_ORIGINS: "https://*.claudemcpcontent.com" });
    const call = async (init: RequestInit) => (await handleChatCardRedeem(new Request(`${ORIGIN}/api/card/redeem`, init), w.chat)).status;
    const ok = { "content-type": "application/json", "x-echo-vault-card": "chat-redeem", origin: "https://a.claudemcpcontent.com" };
    assert.equal(await call({ method: "POST", headers: { ...ok, "content-type": "text/plain" }, body: "{}" }), 415);
    assert.equal(await call({ method: "POST", headers: { ...ok, "x-echo-vault-card": "" }, body: "{}" }), 415);
    assert.equal(await call({ method: "POST", headers: { ...ok, origin: "https://evil.test" }, body: "{}" }), 403);
    assert.equal(await call({ method: "GET", headers: ok }), 405);
    assert.equal(await call({ method: "POST", headers: ok, body: "{not json" }), 400);
    assert.equal(await call({ method: "POST", headers: ok, body: "[]" }), 400);
    assert.equal(await call({ method: "POST", headers: ok, body: JSON.stringify({ pad: "x".repeat(600 * 1024) }) }), 413);
  });
});

// ------------------------------------------------------------------ widget

/** A tiny DOM: enough for the card script, and it THROWS if the script ever touches innerHTML. */
class El {
  tag: string;
  children: El[] = [];
  listeners: Record<string, Array<(e: unknown) => void>> = {};
  attrs: Record<string, string> = {};
  className = "";
  value = "";
  type = "";
  disabled = false;
  autocomplete = "";
  name = "";
  id = "";
  _text = "";
  constructor(tag: string) {
    this.tag = tag;
  }
  set textContent(v: unknown) {
    this._text = String(v);
    this.children = [];
  }
  get textContent(): string {
    return this._text + this.children.map((c) => c.textContent).join("");
  }
  set innerHTML(_v: string) {
    throw new Error("innerHTML was used");
  }
  get innerHTML(): string {
    throw new Error("innerHTML was read");
  }
  appendChild(c: El) {
    this.children.push(c);
    return c;
  }
  replaceChildren() {
    this.children = [];
    this._text = "";
  }
  setAttribute(k: string, v: string) {
    this.attrs[k] = v;
  }
  addEventListener(t: string, f: (e: unknown) => void) {
    (this.listeners[t] ??= []).push(f);
  }
  all(): El[] {
    return [this, ...this.children.flatMap((c) => c.all())];
  }
}

// Lets the widget's promise chains (including crypto.subtle.digest, which runs off-thread) settle.
const tick = async () => {
  for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 5));
};

function runWidget() {
  const root = new El("div");
  const sent: any[] = [];
  const handlers: Array<(e: unknown) => void> = [];
  const fetches: Array<{ url: string; init: any; inputValueAtCall: string | null }> = [];
  let fetchAnswer: any = { ok: true };
  const currentInput: () => El | undefined = () => root.all().find((e) => e.id === "vault-card-secret");
  const parent = { postMessage: (m: unknown) => sent.push(m) };
  const sandbox: Record<string, unknown> = {
    document: { getElementById: () => root, createElement: (t: string) => new El(t), body: { scrollWidth: 300, scrollHeight: 200 } },
    window: { parent, addEventListener: (t: string, f: (e: unknown) => void) => t === "message" && handlers.push(f) },
    crypto: globalThis.crypto,
    TextEncoder,
    btoa,
    Date,
    JSON,
    Math,
    Promise,
    Uint8Array,
    String,
    Number,
    Date_now: Date.now,
    setInterval: () => 1,
    clearInterval: () => undefined,
    fetch: async (url: string, init: any) => {
      fetches.push({ url, init, inputValueAtCall: currentInput()?.value ?? null });
      return { json: async () => fetchAnswer };
    },
  };
  vm.runInNewContext(WIDGET_SCRIPT, sandbox);
  const deliver = (data: unknown) => handlers.forEach((h) => h({ source: parent, data }));
  return { root, sent, deliver, fetches, setAnswer: (a: unknown) => (fetchAnswer = a), input: () => currentInput(), parent };
}

const derived0 = (v: string): string[] => [
  createHash("sha256").update(v).digest("hex"),
  createHash("sha256").update(v).digest("base64"),
  createHash("sha256").update(v).digest("base64url"),
  secretFingerprint(v),
  `${v.length} characters`,
];
const HOSTILE = '<img src=x onerror="alert(1)"><script>steal()</script>';

describe("in-chat card widget", () => {
  it("is static: hostile server-supplied strings are rendered as text only; the typed value never leaves via the host", async () => {
    const wd = runWidget();
    const init = wd.sent.find((m) => m.method === "ui/initialize");
    assert.equal(init.params.protocolVersion, "2026-01-26");
    wd.deliver({ jsonrpc: "2.0", id: init.id, result: {} });
    await tick();
    assert.ok(wd.sent.some((m) => m.method === "ui/notifications/initialized"));
    const cardId = "vc_" + "a".repeat(32);
    wd.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: { ok: true, data: { card_id: cardId } } } });
    await tick();
    const call = wd.sent.find((m) => m.method === "tools/call");
    assert.equal(call.params.name, "entry_card_open");
    assert.deepEqual(Object.keys(call.params.arguments).sort(), ["card_id", "challenge"]);
    assert.match(call.params.arguments.challenge, /^[A-Za-z0-9_-]{43}$/);
    const cap = randomBytes(32).toString("base64url");
    wd.deliver({
      jsonrpc: "2.0",
      id: call.id,
      result: {
        structuredContent: {
          ok: true,
          data: { card_id: cardId, site: HOSTILE, account: null, purpose: null, kind: "api_key", reason: HOSTILE, client_name: HOSTILE, client_id: "oc_x", reentry: false, expires_at: new Date(Date.now() + 600000).toISOString() },
        },
        _meta: { [CHAT_CARD_META_KEY]: { cap, redeem_url: `${ORIGIN}/api/card/redeem`, cap_expires_at: new Date(Date.now() + 600000).toISOString() } },
      },
    });
    await tick();
    const els = wd.root.all();
    assert.ok(els.some((e) => e._text === HOSTILE), "hostile site is shown as plain text");
    assert.ok(!els.some((e) => ["img", "script", "iframe", "a"].includes(e.tag)), "no element was created from hostile data");
    const input = wd.input()!;
    assert.equal(input.type, "password");
    assert.equal(input.autocomplete, "new-password");
    // untrusted click does nothing; a trusted one saves
    input.value = SECRET;
    const save = els.find((e) => e.tag === "button" && e._text === "Save")!;
    save.listeners.click[0]({ isTrusted: false });
    await tick();
    assert.equal(wd.fetches.length, 0, "a synthetic click must not submit");
    // missing account: the widget asks for it
    save.listeners.click[0]({ isTrusted: true });
    await tick();
    assert.equal(wd.fetches.length, 0);
    const account = wd.root.all().find((e) => e.name === "vault-card-account");
    assert.ok(account, "account field is offered for a card without a preset account");
    wd.input()!.value = SECRET;
    account.value = "echo-bot";
    wd.setAnswer({ ok: true, saved_at: "2026-12-06T12:00:00.000Z", entry: { label: "github.com — echo-bot — general" } });
    wd.root.all().find((e) => e.tag === "button" && e._text === "Save")!.listeners.click[0]({ isTrusted: true });
    await tick();
    assert.equal(wd.fetches.length, 1);
    const f = wd.fetches[0];
    assert.equal(f.url, `${ORIGIN}/api/card/redeem`);
    assert.equal(f.init.credentials, "omit");
    assert.equal(f.init.headers["x-echo-vault-card"], "chat-redeem");
    const body = JSON.parse(f.init.body);
    assert.equal(body.secret, SECRET);
    assert.equal(body.cap, cap);
    assert.equal(body.card_id, cardId);
    assert.equal(s256(body.verifier), call.params.arguments.challenge, "the verifier matches the challenge sent to the host");
    assert.equal(f.inputValueAtCall, "", "the input was cleared before the request was sent");
    // Nothing the widget said to the host contains the value, the capability or the verifier.
    const toHost = JSON.stringify(wd.sent);
    for (const s of [SECRET, cap, body.verifier]) assert.ok(!toHost.includes(s), "host-visible traffic carries a secret");
    const status = wd.sent.find((m) => m.method === "ui/message");
    assert.equal(status.params.content.text, `ECHO Vault card ${cardId}: the owner saved the credential. It is stored; use it with entry_use.`);
    assert.ok(!wd.sent.some((m) => m.method === "ui/update-model-context"));
    // The saved state shows the label and the time only; the value is nowhere in the DOM, and no fingerprint or length is shown.
    const shown = wd.root.textContent;
    assert.ok(shown.includes("github.com — echo-bot — general"));
    assert.ok(!/fingerprint|characters|length/i.test(shown), shown);
    assert.ok(!shown.includes(SECRET));
    for (const d of derived0(SECRET)) assert.ok(!shown.includes(d) && !toHost.includes(d), "value-derived material in the widget or host traffic");
  });

  it("a rejected submission clears the field and asks again; cancel posts cancel and stores nothing", async () => {
    const wd = runWidget();
    const cardId = "vc_" + "b".repeat(32);
    wd.deliver({ jsonrpc: "2.0", id: wd.sent[0].id, result: {} });
    wd.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: { ok: true, data: { card_id: cardId } } } });
    await tick();
    const call = wd.sent.find((m) => m.method === "tools/call");
    const cap = randomBytes(32).toString("base64url");
    wd.deliver({
      jsonrpc: "2.0",
      id: call.id,
      result: {
        structuredContent: { ok: true, data: { card_id: cardId, site: "github.com", account: "bot", purpose: "general", kind: "api_key", reason: "r", client_name: "Claude", client_id: "oc", reentry: false, expires_at: new Date(Date.now() + 600000).toISOString() } },
        _meta: { [CHAT_CARD_META_KEY]: { cap, redeem_url: `${ORIGIN}/api/card/redeem`, cap_expires_at: new Date(Date.now() + 600000).toISOString() } },
      },
    });
    await tick();
    wd.input()!.value = "short";
    wd.setAnswer({ ok: false, retryable: true, error: "invalid_input", message: "The secret must be 8-4096 characters." });
    wd.root.all().find((e) => e._text === "Save")!.listeners.click[0]({ isTrusted: true });
    await tick();
    assert.equal(wd.input()!.value, "");
    assert.match(wd.root.textContent, /8-4096 characters/);
    wd.root.all().find((e) => e._text === "Cancel")!.listeners.click[0]({ isTrusted: true });
    await tick();
    assert.equal(JSON.parse(wd.fetches[1].init.body).cancel, true);
    assert.match(wd.root.textContent, /Cancelled/);
    assert.match(wd.sent.filter((m) => m.method === "ui/message").pop().params.content.text, /cancelled/);
  });

  it("a host that does not pass tool _meta to the card gets a clear fallback message, no crash", async () => {
    const wd = runWidget();
    const cardId = "vc_" + "c".repeat(32);
    wd.deliver({ jsonrpc: "2.0", id: wd.sent[0].id, result: {} });
    wd.deliver({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: { ok: true, data: { card_id: cardId } } } });
    await tick();
    const call = wd.sent.find((m) => m.method === "tools/call");
    wd.deliver({ jsonrpc: "2.0", id: call.id, result: { structuredContent: { ok: true, data: { card_id: cardId } } } });
    await tick();
    assert.match(wd.root.textContent, /Telegram link/);
    assert.equal(wd.input(), undefined);
  });

  it("the page: strict hashed CSP, vault-only connect-src, no forbidden APIs, no data in the HTML", () => {
    const html = renderCardWidgetHtml(ORIGIN);
    const csp = widgetCsp(ORIGIN);
    assert.ok(html.includes(`content="${csp}"`));
    assert.ok(csp.includes(`script-src 'sha256-${WIDGET_SCRIPT_HASH}'`) && csp.includes(`style-src 'sha256-${WIDGET_STYLE_HASH}'`));
    assert.ok(csp.includes(`connect-src ${ORIGIN};`) && csp.includes("default-src 'none'"));
    assert.ok(!/unsafe-inline|unsafe-eval|\*|https?:\/\/(?!vault\.example\.test)/.test(csp), csp);
    assert.ok(widgetCsp(null).includes("connect-src 'none'"));
    // The script block in the HTML hashes to what the CSP allows.
    const m = /<script>([\s\S]*)<\/script>/.exec(html)!;
    assert.equal(createHash("sha256").update(m[1]).digest("base64"), WIDGET_SCRIPT_HASH);
    assert.equal(html.split("<script").length, 2, "exactly one script");
    assert.ok(!/<form|<iframe|<img|<link|<a /.test(html));
    assert.ok(!/ src=|href=|style="/.test(html), "no external or inline-style attributes");
    // APIs the card must never use.
    for (const banned of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "document.cookie", "console.", "indexedDB", "location.", "history.", "update-model-context", "XMLHttpRequest", "WebSocket", "sendBeacon", "import("]) {
      assert.ok(!WIDGET_SCRIPT.includes(banned), `widget script uses ${banned}`);
    }
    // Only these host-bound messages exist.
    const methods = [...WIDGET_SCRIPT.matchAll(/(?:request|notify)\("([^"]+)"/g)].map((x) => x[1]).sort();
    assert.deepEqual([...new Set(methods)], ["tools/call", "ui/initialize", "ui/message", "ui/notifications/initialized", "ui/notifications/size-changed"]);
    // The HTML is identical whatever the cards contain: it takes only the vault origin.
    assert.equal(renderCardWidgetHtml(ORIGIN), html);
    assert.equal(readCardWidget({ ECHO_VAULT_PUBLIC_URL: "ftp://x" })._meta.ui.csp.connectDomains.length, 0);
    assert.equal(readCardWidget({ ECHO_VAULT_PUBLIC_URL: "https://u:p@x.test" })._meta.ui.csp.connectDomains.length, 0);
  });
});

// ------------------------------------------------------------------ binding to the requesting client

describe("in-chat card: the capability is bound to the requesting client", () => {
  it("another client opening the card gets exactly the error a missing card gets, and changes nothing", async () => {
    const w = makeWorld();
    const first = await w.requestAndOpen(CLAUDE);
    const before = JSON.stringify(w.caps.dumpForTests());
    const challenge = w.challenge(w.verifier());
    const other = await w.tool(OTHER, "entry_card_open", { card_id: first.cardId, challenge });
    const missing = await w.tool(OTHER, "entry_card_open", { card_id: "vc_" + "e".repeat(32), challenge });
    assert.equal(other.structuredContent.ok, false);
    assert.deepEqual(other.structuredContent, missing.structuredContent, "a foreign card and a missing card are indistinguishable");
    assert.equal(other._meta, undefined);
    assert.equal(JSON.stringify(w.caps.dumpForTests()), before, "the other client did not replace or create a capability");
    // The requesting client's widget still works.
    assert.equal((await w.redeem({ card_id: first.cardId, cap: first.cap, verifier: first.v, secret: SECRET })).status, 200);
  });

  it("the capability row records the requesting client id and nothing about the typed value", async () => {
    const w = makeWorld();
    const { cardId } = await w.requestAndOpen(CLAUDE);
    const rows = w.caps.dumpForTests();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].card_id, cardId);
    assert.equal(rows[0].client_id, CLAUDE.client_id);
  });

  it("a capability whose bound client no longer matches the card is void, with the same fixed refusal", async () => {
    const w = makeWorld();
    const { cardId, v, cap } = await w.requestAndOpen(CLAUDE);
    const wrong = await w.redeem({ card_id: cardId, cap: randomBytes(32).toString("base64url"), verifier: v, secret: SECRET });
    const row = (await w.caps.get(cardId))!;
    await w.caps.put({ ...row, client_id: OTHER.client_id });
    const voided = await w.redeem({ card_id: cardId, cap, verifier: v, secret: SECRET });
    assert.equal(voided.status, 403);
    assert.deepEqual(voided.json, wrong.json, "same fixed error as any other bad capability");
    assert.equal((await w.entries.list({})).length, 0);
  });

  it("redeem has no client identity of its own: possession of cap AND widget-only verifier is the proof", async () => {
    const w = makeWorld();
    const { cardId, cap } = await w.requestAndOpen(CLAUDE);
    // A different client that somehow obtained the capability still cannot present it: no verifier, same fixed refusal.
    const stolen = await w.redeem({ card_id: cardId, cap, secret: SECRET_2 }, { authorization: `Bearer ${OTHER.client_id}` });
    assert.equal(stolen.status, 403);
    assert.equal(stolen.json.error, "invalid_capability");
    assert.equal((await w.entries.list({})).length, 0);
  });
});

// ------------------------------------------------------------------ served from the vault's own surface

describe("in-chat card: nothing third-party handles the typed value", () => {
  it("the page names no origin but the vault's, loads nothing external, and the declared CSP lists only the vault origin", async () => {
    const html = renderCardWidgetHtml(ORIGIN);
    const origins = [...html.matchAll(/https?:\/\/[^\s"'<>;)]+/g)].map((m) => new URL(m[0]).origin);
    assert.deepEqual([...new Set(origins)], [ORIGIN], "the only origin anywhere in the page is the vault");
    assert.ok(!/<(link|img|iframe|frame|object|embed|audio|video|source|base|form|a)\b/i.test(html));
    const markup = html.replace(/<script>[\s\S]*?<\/script>/, "<script></script>").replace(/<style>[\s\S]*?<\/style>/, "<style></style>");
    assert.ok(!/\s(src|href|srcset|action|data)\s*=/i.test(markup), "no external-reference attributes in the markup");
    assert.ok(!/@import|url\(|@font-face/i.test(WIDGET_STYLE));
    assert.ok(!/https?:\/\/|\/\/[a-z0-9.-]+\.[a-z]/i.test(WIDGET_SCRIPT.replace(/\/\/.*$/gm, "")), "the script contains no URL");
    const csp = widgetCsp(ORIGIN);
    const d = Object.fromEntries(csp.split("; ").map((x) => [x.split(" ")[0], x.split(" ").slice(1)]));
    assert.deepEqual(d["connect-src"], [ORIGIN]);
    for (const k of ["default-src", "img-src", "font-src", "media-src", "frame-src", "object-src", "base-uri", "form-action"]) assert.deepEqual(d[k], ["'none'"], k);
    assert.deepEqual(Object.keys(d).sort(), ["base-uri", "connect-src", "default-src", "font-src", "form-action", "frame-src", "img-src", "media-src", "object-src", "script-src", "style-src"]);
    for (const k of ["script-src", "style-src"]) assert.ok(d[k].length === 1 && /^'sha256-[A-Za-z0-9+/=]+'$/.test(d[k][0]), k);
    // The resource metadata the host enforces says the same.
    const w = makeWorld();
    const read = (await w.rpc(CLAUDE, "resources/read", { uri: CARD_WIDGET_URI })).result.contents[0];
    assert.deepEqual(read._meta.ui.csp, { connectDomains: [ORIGIN], resourceDomains: [], frameDomains: [], baseUriDomains: [] });
    assert.equal(read.text, html);
  });

  it("the widget's only network call is a fetch to the redeem URL the server named, and the widget has no other egress", () => {
    const calls = [...WIDGET_SCRIPT.matchAll(/\bfetch\(/g)].length;
    assert.equal(calls, 1);
    for (const banned of ["WebSocket", "EventSource", "XMLHttpRequest", "sendBeacon", "importScripts", "Worker(", "window.open", "createElement(\"script\")", "createElement(\"iframe\")", "createElement(\"img\")", "createElement(\"link\")", "createElement(\"a\")"]) {
      assert.ok(!WIDGET_SCRIPT.includes(banned), banned);
    }
  });
});

// ------------------------------------------------------------------ the Telegram path is unchanged

describe("in-chat card: the Telegram link path is byte-for-byte what it was before this branch", () => {
  const golden = JSON.parse(readFileSync(new URL("./telegram-transcript.golden.json", import.meta.url), "utf8")) as { both: unknown; telegram: unknown };
  const base = { TELEGRAM_BOT_TOKEN: ENV.TELEGRAM_BOT_TOKEN, ECHO_VAULT_APPROVER_TELEGRAM_ID: ENV.ECHO_VAULT_APPROVER_TELEGRAM_ID, ECHO_VAULT_PUBLIC_URL: ORIGIN };

  it("golden transcript was captured on main and holds the whole flow, without the typed value", () => {
    const text = JSON.stringify(golden);
    assert.ok(!text.includes(TRANSCRIPT_SECRET));
    for (const key of ["request", "telegram", "page_get", "status_pending", "page_post", "page_after", "status_done", "entry_list", "stored_entries", "stored_cards", "stored_ledger"]) {
      assert.ok(key in (golden.both as object), key);
    }
    assert.equal(JSON.stringify(golden.both), JSON.stringify(golden.telegram), "main ignores the setting; both transcripts are identical");
  });

  it("delivery=telegram: requests, responses and stored rows equal the golden transcript", async () => {
    const got = await runTelegramFlow({ ...base, ECHO_VAULT_CARD_DELIVERY: "telegram" });
    assert.equal(JSON.stringify(got), JSON.stringify(golden.telegram));
  });

  it("a host without UI support (delivery unset = both, the card tools called as plain tools): equal to the golden transcript", async () => {
    const got = await runTelegramFlow({ ...base });
    assert.equal(JSON.stringify(got), JSON.stringify(golden.both));
  });

  it("an unknown setting value behaves as both, so it is the same transcript too", async () => {
    assert.equal(JSON.stringify(await runTelegramFlow({ ...base, ECHO_VAULT_CARD_DELIVERY: "carrier-pigeon" })), JSON.stringify(golden.both));
  });

  it("the transcript harness itself would catch a change (sanity: chat delivery differs)", async () => {
    const got = await runTelegramFlow({ ...base, ECHO_VAULT_CARD_DELIVERY: "chat" }).catch(() => "threw");
    assert.notEqual(JSON.stringify(got), JSON.stringify(golden.both));
  });
});

// ------------------------------------------------------------------ SQL store (real migrations on PGlite)

describe("in-chat card: SQL capability store on PGlite", () => {
  it("puts, replaces, counts attempts, spends, cascades with its card, and has no secret column", async () => {
    const { PGlite } = await import("@electric-sql/pglite");
    const pg = new PGlite();
    for (const f of ["0005_vault_entries.sql", "0007_vault_entry_rotation.sql", "0012_vault_cookie_entries.sql", "0014_vault_card_caps.sql"]) {
      await pg.exec(readFileSync(new URL(`../../../../migrations/${f}`, import.meta.url), "utf8"));
    }
    const sql = { query: async (text: string, params: unknown[] = []) => (await pg.query(text, params)).rows } as unknown as Sql;
    const provider = async () => sql;
    const clock = { t: Date.parse("2026-12-06T12:00:00.000Z") };
    const deps: ChatCardDeps = {
      entries: new SqlEntryStore(provider),
      cards: new SqlCardStore(provider),
      caps: new SqlCardCapStore(provider),
      backend: new FakeVaultBackend(),
      ledger: async () => undefined,
      fetch: (async () => new Response(JSON.stringify({ ok: true, result: {} }))) as typeof fetch,
      env: ENV,
      now: () => clock.t,
    };
    const receipt = await requestCard({ client: CLAUDE, site: "github.com", account: "sqlbot", kind: "api_key", reason: "sql test" }, deps);
    const v1 = randomBytes(32).toString("base64url");
    const o1 = await openChatCard({ client: CLAUDE, card_id: receipt.card_id, challenge: s256(v1) }, deps);
    const o2 = await openChatCard({ client: CLAUDE, card_id: receipt.card_id, challenge: s256(v1) }, deps);
    assert.notEqual(o1.cap, o2.cap);
    const rows = (await pg.query("select * from vault_card_caps")).rows as any[];
    assert.equal(rows.length, 1, "a re-open replaces the row");
    assert.equal(rows[0].cap_hash, createHash("sha256").update(o2.cap).digest("hex"));
    assert.ok(!JSON.stringify(rows).includes(o2.cap) && !JSON.stringify(rows).includes(v1));
    const caps = deps.caps!;
    assert.equal(await caps.bump(receipt.card_id), 1);
    assert.equal(await caps.bump(receipt.card_id), 2);
    await caps.spend(receipt.card_id);
    assert.equal((await caps.get(receipt.card_id))!.spent, true);
    const cols = (await pg.query("select column_name from information_schema.columns where table_name = 'vault_card_caps'")).rows.map((r: any) => r.column_name);
    for (const c of cols) assert.ok(!/^(secret|value|password|cap|verifier|token)$/.test(c), `unexpected column ${c}`);
    await pg.exec("delete from vault_cards");
    assert.equal(((await pg.query("select count(*)::int as n from vault_card_caps")).rows[0] as { n: number }).n, 0, "cascade");
    await pg.close();
  });
});
