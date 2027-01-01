// library-first: reuses the fakes of entry-transfer.test.ts
/**
 * entry_create_key tests. Everything is in-memory or faked: stores, the vault
 * backend, Telegram and the site that makes the key. No network, no real vault.
 *
 * The invariant under test: neither the credential used nor the new key ever
 * reaches a tool result, a ledger row, an approval prompt or a log line.
 */
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { FakeVaultBackend } from "../backend.ts";
import { MemoryApprovalStore } from "./approvals.ts";
import { handleCardRequest } from "./card-pages.ts";
import { EntryError, MemoryCardStore, MemoryEntryStore, type CardsDeps } from "./cards.ts";
import type { ClientIdentity, LedgerEntryInput } from "./contracts.ts";
import { MemoryEntryGrantStore } from "./entry-grants.ts";
import { CREATE_KEY_CAPABILITY, CREATE_KEY_SERVICES, CreateKeyInputError, keyRecipe, parseKeyName, readCreatedKey, storeNewEntry } from "./entry-create-key.ts";
import { dispatchTool, listTools, type GatewayDeps, type GatewayResult } from "./gateway.ts";
import { Ledger, MemoryLedgerStore } from "./ledger.ts";
import { lookupCapability, requiredScope } from "./policy-engine.ts";
import { MemoryRateLimitStore, setDefaultRateLimitStore } from "./rate-limit-store.ts";
import { handleTelegramWebhook } from "./telegram.ts";
import { eshMappingFor } from "../v4/esh-gateway.ts";

// Rate-limit state defaults to the shared SQL store; this file keeps it in memory.
setDefaultRateLimitStore(new MemoryRateLimitStore());

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const ORIGIN = "https://vault.example.test";
const APPROVER_ID = 424242;
const WEBHOOK_SECRET = "test-webhook-secret-0123456789";
const ENV: NodeJS.ProcessEnv = {
  TELEGRAM_BOT_TOKEN: "123456789:AAH_TESTONLY_bot_token_do_not_use_0123456789",
  ECHO_VAULT_APPROVER_TELEGRAM_ID: String(APPROVER_ID),
  ECHO_VAULT_PUBLIC_URL: ORIGIN,
  ECHO_VAULT_APPROVAL_HMAC_KEY: "test-only-approval-hmac-key-0123456789abcdef",
  ECHO_VAULT_TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET,
};
const PUBLIC_IP = "140.82.112.5";

// Fake values. The source one contains characters that change under URL encoding and JSON
// escaping, and neither looks like a provider token, so only the registered-value redaction
// (not a pattern rule) can be what removes them.
const MANAGER_SECRET = "TESTONLY-fake-management+cred/Z9y8x7";
const NEW_SECRET = ["xai", "TESTONLYfakeNewKeyA1b2c3d4e5f6"].join("-");
const ALL_SECRETS = [MANAGER_SECRET, NEW_SECRET];

const SITE = "x.ai";
const HOST = "management-api.x.ai";
const TEAM = "11111111-2222-4333-8444-555555555555";
const KEY_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const TASK = "Make a key for the phone agent";

// Process output (logs) is captured for the whole file and scanned for secrets at the end.
const captured: string[] = [];
const restores: Array<() => void> = [];
const everyResult: unknown[] = [];
const everyLedgerRow: unknown[] = [];
const everyPrompt: unknown[] = [];

before(() => {
  for (const stream of [process.stdout, process.stderr]) {
    const orig = stream.write.bind(stream);
    const isErr = stream === process.stderr;
    stream.write = ((chunk: unknown, enc?: unknown, cb?: unknown) => {
      captured.push(typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("latin1"));
      // Keep the vault logger's stderr lines out of the report; stdout carries the test runner's stream.
      return isErr ? true : orig(chunk as never, enc as never, cb as never);
    }) as typeof stream.write;
    restores.push(() => {
      stream.write = orig as typeof stream.write;
    });
  }
});

/** Every spelling of a secret this file looks for: raw, URL-encoded, base64 (padded or not), base64url, JSON-escaped. */
function spellings(secret: string): string[] {
  const b64 = Buffer.from(secret).toString("base64");
  return [...new Set([secret, encodeURIComponent(secret), b64, b64.replace(/=+$/, ""), Buffer.from(secret).toString("base64url"), JSON.stringify(secret).slice(1, -1)])];
}

function scan(label: string, value: unknown): void {
  const blob = typeof value === "string" ? value : JSON.stringify(value);
  for (const secret of ALL_SECRETS) {
    for (const form of spellings(secret)) assert.equal(blob.includes(form), false, `${label} contains a secret (or an encoding of one)`);
  }
}

after(() => {
  for (const restore of restores) restore();
  scan("captured process output", captured.join("\n"));
  scan("every tool result", everyResult);
  scan("every ledger row", everyLedgerRow);
  scan("every Telegram prompt", everyPrompt);
});

interface SiteCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

function makeWorld() {
  const telegram: Array<{ method: string; payload: Record<string, unknown> }> = [];
  const telegramFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    assert.ok(url.startsWith("https://api.telegram.org/bot"), "telegram fetch used for a non-telegram URL");
    const payload = JSON.parse(String(init?.body ?? "{}"));
    telegram.push({ method: url.split("/").pop() ?? "", payload });
    everyPrompt.push(payload);
    return new Response(JSON.stringify({ ok: true, result: { message_id: telegram.length } }), { status: 200 });
  }) as typeof fetch;

  // The destination's own site. By default it stores what it is sent and answers with an id.
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "set-cookie": "session=abc" } });
  const site = {
    calls: [] as SiteCall[],
    respond: ((): Response => json(200, { apiKey: NEW_SECRET, apiKeyId: KEY_ID, name: "phone-agent" })) as (call: SiteCall) => Response,
    json,
  };
  const siteFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const call: SiteCall = { url: new URL(String(input)).href, method: init?.method ?? "GET", headers, body: typeof init?.body === "string" ? init.body : null };
    site.calls.push(call);
    return site.respond(call);
  }) as typeof fetch;

  const backend = new FakeVaultBackend();
  const ledgerStore = new MemoryLedgerStore();
  const ledger = new Ledger({ store: ledgerStore });
  const approvalStore = new MemoryApprovalStore();
  // The entry store, with every call counted (the missing-scope test asserts it is never touched).
  let entryStoreCalls = 0;
  const entries = new Proxy(new MemoryEntryStore(), {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        entryStoreCalls += 1;
        return (value as (...a: unknown[]) => unknown).apply(target, args);
      };
    },
  });
  /** When set, a ledger write the predicate matches fails, as an unreachable ledger would. */
  let ledgerDown: ((row: LedgerEntryInput) => boolean) | null = null;
  const ledgerSink = async (input: LedgerEntryInput) => {
    if (ledgerDown?.(input)) throw Object.assign(new Error("ledger unreachable"), { code: "ledger_unavailable" });
    return ledger.append(input);
  };
  const cards: CardsDeps = { entries, cards: new MemoryCardStore(), backend, ledger: ledgerSink, fetch: telegramFetch, env: ENV };
  const deps: GatewayDeps = {
    ledger: ledgerSink,
    listLedger: (opts) => ledger.list(opts),
    verifyLedger: () => ledger.verify(),
    ledgerHead: () => ledger.head(),
    approvals: { store: approvalStore, fetch: telegramFetch, env: ENV },
    rules: [],
    cards,
    grants: new MemoryEntryGrantStore(),
    fetch: siteFetch,
    resolveHost: async () => [PUBLIC_IP],
  };

  const callWith = async (identity: ClientIdentity, name: string, args: unknown, withDeps: GatewayDeps): Promise<GatewayResult> => {
    const result = await dispatchTool(identity, name, args, withDeps);
    everyResult.push(result);
    return result;
  };
  const call = (identity: ClientIdentity, name: string, args: unknown = {}) => callWith(identity, name, args, deps);

  /** The owner taps a button on their phone: replay the callback_data of that approval's prompt through the real webhook handler. */
  const tap = async (approvalId: string, action: "Approve" | "Deny" = "Approve"): Promise<void> => {
    type Keyboard = { inline_keyboard?: Array<Array<{ text: string; callback_data: string }>> };
    const prompt = [...telegram].reverse().find((c) => (c.payload.reply_markup as Keyboard | undefined)?.inline_keyboard?.[0]?.some((b) => b.callback_data.includes(approvalId)));
    assert.ok(prompt, "no Telegram prompt for that approval");
    const data = (prompt.payload.reply_markup as Required<Keyboard>).inline_keyboard[0].find((b) => b.text === action)?.callback_data;
    const res = await handleTelegramWebhook(
      new Request(`${ORIGIN}/api/telegram/webhook`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-telegram-bot-api-secret-token": WEBHOOK_SECRET },
        body: JSON.stringify({ callback_query: { id: "cq1", from: { id: APPROVER_ID }, data, message: { message_id: 1, chat: { id: APPROVER_ID } } } }),
      }),
      { store: approvalStore, fetch: telegramFetch, env: ENV },
    );
    assert.equal(res.status, 200);
  };

  /** Create an entry through the card flow (the agent asks, the owner types the secret) and return its id. */
  const seed = async (opts: { site: string; account: string; kind: string; secret: string }): Promise<string> => {
    const seeder = client("oc_seeder", ["vault.read", "vault.write"]);
    expectOk(await call(seeder, "entry_request_card", { site: opts.site, account: opts.account, kind: opts.kind, reason: "seed an entry for the test" }));
    const text = [...telegram].reverse().find((c) => typeof c.payload.text === "string" && /\/card\//.test(c.payload.text as string));
    const token = /\/card\/([A-Za-z0-9_-]{43})/.exec(String(text?.payload.text))?.[1];
    assert.ok(token, "no card link was sent to the owner");
    const res = await handleCardRequest(
      new Request(`${ORIGIN}/card/${token}`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", origin: "null", "sec-fetch-site": "same-origin" },
        body: new URLSearchParams({ secret: opts.secret }).toString(),
      }),
      token,
      cards,
    );
    assert.equal(res.status, 200, "the card accepted the test value");
    const listed = expectOk(await call(seeder, "entry_list", { site: opts.site })).entries as Array<Record<string, unknown>>;
    const id = listed.find((e) => e.account === opts.account && e.kind === opts.kind)?.id;
    assert.ok(typeof id === "string", "seeded entry has an id");
    return id;
  };

  const entryOf = async (site: string, account: string): Promise<Record<string, unknown>> => {
    const listed = expectOk(await call(client("oc_seeder", ["vault.read", "vault.write"]), "entry_list", { site })).entries as Array<Record<string, unknown>>;
    const found = listed.find((e) => e.account === account);
    assert.ok(found, `entry ${site}/${account} exists`);
    return found;
  };

  const rows = async () => {
    const all = await ledgerStore.scanAscending(0, 10_000);
    everyLedgerRow.push(all);
    return all;
  };
  const keyRows = async () => (await rows()).filter((r) => r.capability === CREATE_KEY_CAPABILITY);
  /** Approval prompts sent so far (messages with Approve / Deny buttons). */
  const prompts = () => telegram.filter((c) => c.payload.reply_markup !== undefined).map((c) => String(c.payload.text));

  return {
    deps,
    call,
    callWith,
    tap,
    seed,
    entryOf,
    site,
    telegram,
    prompts,
    ledger,
    rows,
    keyRows,
    entryStoreCalls: () => entryStoreCalls,
    setLedgerDown: (predicate: ((row: LedgerEntryInput) => boolean) | null) => {
      ledgerDown = predicate;
    },
  };
}

type World = ReturnType<typeof makeWorld>;

function client(id: string, scopes: string[]): ClientIdentity {
  return { client_id: id, name: id, kind: "oauth", scopes };
}

function expectFail(result: GatewayResult, error: string): Extract<GatewayResult, { ok: false }> {
  assert.equal(result.ok, false, JSON.stringify(result));
  if (result.ok) throw new Error("unreachable");
  assert.equal(result.error, error, JSON.stringify(result));
  return result;
}

function expectOk(result: GatewayResult): Record<string, unknown> {
  assert.equal(result.ok, true, JSON.stringify(result));
  if (!result.ok) throw new Error("unreachable");
  return result.data as Record<string, unknown>;
}

const AGENT = client("oc_create_key_agent", ["vault.read", "vault.write"]);

async function world(kind = "api_key"): Promise<World & { managerId: string }> {
  const w = makeWorld();
  return { ...w, managerId: await w.seed({ site: SITE, account: "manager", kind, secret: MANAGER_SECRET }) };
}

function createArgs(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { service: SITE, account: "manager", team_id: TEAM, permissions: ["api-key:model:*", "api-key:endpoint:*"], new_account: "phone-agent", task: TASK, ...over };
}

/** Ask, have the owner approve that exact request, and run it. */
async function approveAndRun(w: World, args: Record<string, unknown>, deps: GatewayDeps = w.deps): Promise<GatewayResult> {
  const ask = expectFail(await w.callWith(AGENT, "entry_create_key", args, deps), "approval_required");
  await w.tap(String(ask.approval_id));
  return w.callWith(AGENT, "entry_create_key", { ...args, approval_id: ask.approval_id }, deps);
}

// ---------------------------------------------------------------------------
// The pure parts (entry-create-key.ts)
// ---------------------------------------------------------------------------

describe("entry-create-key.ts: recipes", () => {
  const recipe = keyRecipe(SITE);

  it("knows its services and nothing else", () => {
    assert.deepEqual(CREATE_KEY_SERVICES, ["x.ai"]);
    for (const other of ["github.com", "constructor", "__proto__", "", null, 7]) assert.throws(() => keyRecipe(other), CreateKeyInputError);
  });

  it("builds one fixed request and shows all of it", () => {
    const request = recipe.request("phone-agent", createArgs());
    assert.deepEqual([request.host, request.path], [HOST, `/auth/teams/${TEAM}/api-keys`]);
    assert.deepEqual(JSON.parse(request.bodyText), { name: "phone-agent", acls: ["api-key:model:*", "api-key:endpoint:*"] });
    for (const part of [TEAM, "api-key:model:*", "api-key:endpoint:*"]) assert.ok(request.shown.includes(part));
  });

  it("refuses teams, permissions and names that are not plain", () => {
    for (const team_id of [undefined, "", "../admin", `${TEAM}/x`, `${TEAM}\n`, TEAM.toUpperCase().replace(/1/g, "A")]) {
      assert.throws(() => recipe.request("phone-agent", createArgs({ team_id })), CreateKeyInputError);
    }
    for (const permissions of [undefined, [], "api-key:model:*", ["admin:*"], ["api-key:model:*\nadmin:*"], ["api-key:model:"], Array(5).fill("api-key:model:*")]) {
      assert.throws(() => recipe.request("phone-agent", createArgs({ permissions })), CreateKeyInputError);
    }
    for (const name of ["", "a", "Has Space", "x".repeat(41), "a\nb", "-a", 5]) assert.throws(() => parseKeyName(name), CreateKeyInputError);
  });

  it("takes a key only from its own field, in the service's form", () => {
    const read = (body: unknown) => readCreatedKey(recipe, typeof body === "string" ? body : JSON.stringify(body));
    assert.deepEqual(read({ apiKey: NEW_SECRET, apiKeyId: KEY_ID }), { secret: NEW_SECRET, id: KEY_ID });
    for (const body of ["", "not json", "null", [], { apiKey: "phone-agent" }, { apiKey: 5 }, { redactedApiKey: NEW_SECRET }, { data: { apiKey: NEW_SECRET } }]) assert.equal(read(body).secret, null);
    // The id can never carry the key.
    for (const apiKeyId of [NEW_SECRET, NEW_SECRET.slice(4, 30), `${KEY_ID}x`, 7]) assert.equal(read({ apiKey: NEW_SECRET, apiKeyId }).id, null);
  });
});

// ---------------------------------------------------------------------------
// The tool
// ---------------------------------------------------------------------------

describe("entry_create_key", () => {
  it("is listed, tier 2, needs vault.write, and takes no address or field name", () => {
    const tool = listTools().find((t) => t.name === "entry_create_key");
    assert.ok(tool);
    const fields = Object.keys((tool.inputSchema as { properties: Record<string, unknown> }).properties);
    for (const field of ["host", "url_path", "method", "body", "secret_path", "id_path", "auth"]) assert.equal(fields.includes(field), false, field);
    assert.equal(lookupCapability(CREATE_KEY_CAPABILITY)?.tier, 2);
    assert.equal(requiredScope(CREATE_KEY_CAPABILITY), "vault.write");
  });

  it("stores the new key after approval, and the stored entry works", async () => {
    const w = await world();
    const ask = expectFail(await w.call(AGENT, "entry_create_key", createArgs()), "approval_required");
    assert.equal(w.site.calls.length, 0, "nothing is sent before the owner approves");
    const prompt = w.prompts().at(-1) ?? "";
    for (const part of ["CREATE a new x.ai key", "phone-agent", TEAM, "api-key:model:*", "api-key:endpoint:*", "created by the vault", TASK]) assert.ok(prompt.includes(part), part);
    await w.tap(String(ask.approval_id));
    const done = expectOk(await w.call(AGENT, "entry_create_key", { ...createArgs(), approval_id: ask.approval_id }));
    assert.deepEqual([done.provider_key_id, done.status], [KEY_ID, 200]);
    assert.deepEqual(Object.keys(done).sort(), ["entry", "provider_key_id", "status", "used"], "the service's answer is not returned");
    assert.equal(w.site.calls.length, 1);
    assert.equal(w.site.calls[0].url, `https://${HOST}/auth/teams/${TEAM}/api-keys`);
    assert.equal(w.site.calls[0].headers.authorization, `Bearer ${MANAGER_SECRET}`);

    // Use the new entry: the site must receive exactly the key it made.
    w.site.respond = () => w.site.json(200, { ok: true });
    const use = { site: SITE, account: "phone-agent", method: "POST", url_path: "/v1/ping", body: {}, task: "prove the stored key works" };
    const askUse = expectFail(await w.call(AGENT, "entry_use", use), "approval_required");
    await w.tap(String(askUse.approval_id));
    expectOk(await w.call(AGENT, "entry_use", { ...use, approval_id: askUse.approval_id }));
    assert.equal(w.site.calls.at(-1)?.headers.authorization, `Bearer ${NEW_SECRET}`);

    // One row for the new entry and one for the entry that was used.
    const rows = await w.keyRows();
    assert.deepEqual(rows.map((r) => r.result), ["pending_approval", "committing", "ok", "ok"]);
    assert.deepEqual(rows.slice(2).map((r) => r.credential_ref), [(await w.entryOf(SITE, "phone-agent")).ref, (await w.entryOf(SITE, "manager")).ref]);
  });

  it("asks again every time, and an approval covers only what was shown", async () => {
    const w = await world();
    const ask = expectFail(await w.call(AGENT, "entry_create_key", createArgs()), "approval_required");
    await w.tap(String(ask.approval_id));
    for (const change of [
      { permissions: ["api-key:model:*"] },
      { team_id: TEAM.replace("1111", "9999") },
      { new_account: "someone-else" },
      { new_purpose: "other" },
      { task: "something else" },
    ]) {
      expectFail(await w.call(AGENT, "entry_create_key", { ...createArgs(change), approval_id: ask.approval_id }), "approval_digest_mismatch");
    }
    assert.equal(w.site.calls.length, 0);
    expectOk(await w.call(AGENT, "entry_create_key", { ...createArgs(), approval_id: ask.approval_id }));
    expectFail(await w.call(AGENT, "entry_create_key", createArgs({ new_account: "second" })), "approval_required");
  });

  it("refuses a taken name, bad arguments and arguments it does not have, without asking or sending", async () => {
    const w = await world();
    expectOk(await approveAndRun(w, createArgs()));
    const [prompts, calls] = [w.prompts().length, w.site.calls.length];
    expectFail(await w.call(AGENT, "entry_create_key", createArgs()), "entry_exists");
    for (const over of [{ service: "github.com" }, { team_id: "x" }, { permissions: ["admin:*"] }, { new_account: "Bad Name" }, { host: "evil.example" }, { secret_path: "name" }, { id_path: "apiKey" }]) {
      expectFail(await w.call(AGENT, "entry_create_key", createArgs({ new_account: "other", ...over })), "invalid_arguments");
    }
    assert.deepEqual([w.prompts().length, w.site.calls.length], [prompts, calls]);
  });

  it("refuses a request that the owner could not see in full", async () => {
    const w = await world();
    const long = `api-key:model:${"m".repeat(40)}`;
    expectFail(await w.call(AGENT, "entry_create_key", createArgs({ permissions: [long, long, long, long], new_purpose: "p".repeat(64) })), "invalid_arguments");
    assert.equal(w.prompts().length, 0);
  });

  it("refuses a request whose permission would be masked in the prompt", async () => {
    const w = await world();
    const hidden = `api-key:model:${["sk", "a".repeat(40)].join("-")}`;
    expectFail(await w.call(AGENT, "entry_create_key", createArgs({ permissions: [hidden] })), "invalid_arguments");
    assert.deepEqual([w.prompts().length, w.site.calls.length], [0, 0]);
  });

  it("picks the key of an account that also has a password", async () => {
    const w = await world();
    await w.seed({ site: SITE, account: "manager", kind: "password", secret: "TESTONLY-fake-password-value" });
    const out = expectOk(await approveAndRun(w, createArgs()));
    assert.equal((out.used as Record<string, unknown>).kind, "api_key");
    assert.ok((w.prompts().at(-1) ?? "").includes("Using the api_key"));
  });

  it("uses only key entries, and looks nothing up for a client without the scope", async () => {
    const w = await world("password");
    expectFail(await w.call(AGENT, "entry_create_key", createArgs()), "entry_kind_not_usable");
    const before = w.entryStoreCalls();
    expectFail(await w.call(client("oc_read_only", ["vault.read"]), "entry_create_key", createArgs()), "missing_scope");
    assert.equal(w.entryStoreCalls(), before);
  });

  it("returns nothing of an answer that holds the key in the wrong place", async () => {
    for (const body of [{ name: NEW_SECRET }, { keys: { [NEW_SECRET]: {} } }, { apiKeyId: NEW_SECRET }, { apiKey: "phone-agent", note: NEW_SECRET }]) {
      const w = await world();
      w.site.respond = () => w.site.json(200, body);
      const out = expectFail(await approveAndRun(w, createArgs()), "key_not_found_in_answer") as Record<string, unknown>;
      assert.equal(out.key_may_exist, true);
      assert.deepEqual(Object.keys(out).filter((k) => !["ok", "error", "detail", "status", "key_may_exist", "entry_id"].includes(k)), []);
      assert.equal((await w.keyRows()).at(-1)?.error, "key_not_found_in_answer");
      assert.equal((expectOk(await w.call(AGENT, "entry_list", { site: SITE })).entries as unknown[]).length, 1);
    }
  });

  it("keeps the next approval prompt readable after an answer that echoes plain words", async () => {
    const w = await world();
    w.site.respond = () => w.site.json(200, { apiKey: "CREATE a new x.ai key", name: "phone-agent" });
    expectFail(await approveAndRun(w, createArgs()), "key_not_found_in_answer");
    expectFail(await w.call(AGENT, "entry_create_key", createArgs({ new_account: "next" })), "approval_required");
    assert.ok((w.prompts().at(-1) ?? "").includes("CREATE a new x.ai key"));
  });

  it("returns no answer text on a refusal, never flags the entry, and says when a key may exist", async () => {
    for (const [status, error, mayExist] of [
      [400, "site_refused", false],
      [401, "site_rejected_credential", false],
      [403, "site_forbidden", false],
      [429, "site_refused", false],
      [302, "site_refused", true],
      [500, "site_refused", true],
      [504, "site_refused", true],
    ] as const) {
      const w = await world();
      w.site.respond = () => w.site.json(status, { message: `no ${NEW_SECRET}`, other: NEW_SECRET });
      const out = expectFail(await approveAndRun(w, createArgs()), error) as Record<string, unknown>;
      assert.equal(out.key_may_exist, mayExist, String(status));
      assert.equal("body" in out, false);
      assert.equal((await w.entryOf(SITE, "manager")).status, "active");
    }
  });

  it("says so when the key was made but could not be stored, and leaves no half entry", async () => {
    const w = await world();
    const entries = w.deps.cards?.entries as MemoryEntryStore;
    const broken = new Proxy(entries, {
      get: (target, prop) => (prop === "insert" ? async () => Promise.reject(new Error("store down")) : (...args: unknown[]) => (Reflect.get(target, prop) as (...a: unknown[]) => unknown).apply(target, args)),
    });
    const out = expectFail(await approveAndRun(w, createArgs(), { ...w.deps, cards: { ...w.deps.cards, entries: broken } }), "key_created_not_stored") as Record<string, unknown>;
    assert.deepEqual([out.key_may_exist, out.provider_key_id], [true, KEY_ID]);
    assert.equal((expectOk(await w.call(AGENT, "entry_list", { site: SITE })).entries as unknown[]).length, 1);
  });

  it("keeps the secret when the row was added but the insert reported a failure", async () => {
    const entries = new MemoryEntryStore();
    const backend = new FakeVaultBackend();
    const late = new Proxy(entries, {
      get: (target, prop) => {
        const value = Reflect.get(target, prop) as (...a: unknown[]) => unknown;
        if (prop !== "insert") return value.bind(target);
        return async (...args: unknown[]) => {
          await value.apply(target, args);
          throw new Error("connection lost after commit");
        };
      },
    });
    const deps: CardsDeps = { entries: late, cards: new MemoryCardStore(), backend, ledger: async () => undefined, env: ENV };
    const entry = await storeNewEntry({ site: SITE, account: "late", purpose: "test", kind: "api_key" }, NEW_SECRET, deps);
    assert.equal(entry.account, "late");
    const { openEntryVault } = await import("./cards.ts");
    assert.equal(await openEntryVault({ ...deps, entries }).readSecret(entry), NEW_SECRET);
  });

  it("tries the vault write a second time before giving a key up", async () => {
    const w = await world();
    const backend = w.deps.cards?.backend as FakeVaultBackend;
    let puts = 0;
    const flaky = new Proxy(backend, {
      get: (target, prop) => {
        const value = Reflect.get(target, prop);
        if (prop === "put") return async (...args: unknown[]) => (puts++ === 0 ? Promise.reject(new Error("blip")) : (value as (...a: unknown[]) => unknown).apply(target, args));
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    expectOk(await approveAndRun(w, createArgs(), { ...w.deps, cards: { ...w.deps.cards, backend: flaky } }));
    assert.equal(puts, 2);
  });

  it("says a key may exist when the connection dies after sending", async () => {
    const w = await world();
    w.site.respond = () => {
      throw new Error("socket hang up");
    };
    const out = (await approveAndRun(w, createArgs())) as unknown as Record<string, unknown>;
    assert.deepEqual([out.ok, out.key_may_exist], [false, true]);
  });

  it("does not run when the ledger is down, and never hides a stored key when only a last row fails", async () => {
    const w = await world();
    let ask = expectFail(await w.call(AGENT, "entry_create_key", createArgs()), "approval_required");
    await w.tap(String(ask.approval_id));
    w.setLedgerDown((row) => row.capability === CREATE_KEY_CAPABILITY && row.result === "committing");
    expectFail(await w.call(AGENT, "entry_create_key", { ...createArgs(), approval_id: ask.approval_id }), "ledger_unavailable");
    assert.equal(w.site.calls.length, 0);
    w.setLedgerDown(null);
    ask = expectFail(await w.call(AGENT, "entry_create_key", createArgs({ task: "again" })), "approval_required");
    await w.tap(String(ask.approval_id));
    w.setLedgerDown((row) => row.capability === CREATE_KEY_CAPABILITY && row.result === "ok");
    const out = (await w.call(AGENT, "entry_create_key", { ...createArgs({ task: "again" }), approval_id: ask.approval_id })) as unknown as Record<string, unknown>;
    w.setLedgerDown(null);
    assert.deepEqual([out.ok, out.key_may_exist], [false, false]);
    assert.deepEqual([(out.entry as Record<string, unknown>).account, out.provider_key_id, out.error], ["phone-agent", KEY_ID, "ledger_unavailable"]);
    // The row that did get written says that a key was stored.
    assert.equal((await w.keyRows()).at(-1)?.error, "key_stored_unledgered");
  });

  it("gives the key's id when the answer holds no key it recognises", async () => {
    const w = await world();
    w.site.respond = () => w.site.json(200, { apiKey: "other-form", apiKeyId: KEY_ID });
    const out = expectFail(await approveAndRun(w, createArgs()), "key_not_found_in_answer") as Record<string, unknown>;
    assert.deepEqual([out.key_may_exist, out.provider_key_id], [true, KEY_ID]);
    // An "id" that repeats the key field is the key, whatever form it has.
    assert.deepEqual(readCreatedKey(keyRecipe(SITE), JSON.stringify({ apiKey: KEY_ID, apiKeyId: KEY_ID })), { secret: null, id: null });
  });

  it("removes the secret only when the name was taken", async () => {
    for (const [code, kept] of [["entry_exists", false], ["entry_store_failed", true]] as const) {
      // What the backend holds at the end: a destroyed secret is overwritten with random filler, not removed.
      class Watched extends FakeVaultBackend {
        values = () => [...this.secrets.values()];
      }
      const backend = new Watched();
      const entries = new Proxy(new MemoryEntryStore(), {
        get: (target, prop) => (prop === "insert" ? async () => Promise.reject(new EntryError(code, "no")) : (Reflect.get(target, prop) as (...a: unknown[]) => unknown).bind(target)),
      });
      const deps: CardsDeps = { entries, cards: new MemoryCardStore(), backend, ledger: async () => undefined, env: ENV };
      await assert.rejects(storeNewEntry({ site: SITE, account: "x", purpose: "test", kind: "api_key" }, NEW_SECRET, deps));
      assert.equal(backend.values().includes(NEW_SECRET), kept, code);
    }
  });

  it("does not let an ESH grant or a service envelope stand in for the owner", () => {
    const mapping = eshMappingFor(CREATE_KEY_CAPABILITY, { entry_id: "ve_1" });
    assert.deepEqual(mapping, { action: "entry.use", tier: "T3", entryId: "ve_1", extraEntryIds: [], ceilingOnly: true });
  });
});
