/**
 * Replays the Telegram-link card flow end to end and returns a normalised transcript of everything
 * observable: the MCP results the agent receives, the Telegram payload, the card page's responses,
 * and every stored row (entries, cards, ledger, vault backend).
 *
 * It uses only APIs that existed before the in-chat card. `telegram-transcript.fixture.json` was produced by
 * running this exact function on `main` (before the in-chat card); chat-card.test.ts replays it on this branch
 * and requires byte-for-byte equality for ECHO_VAULT_CARD_DELIVERY unset ("both", which is also what a host
 * with no UI support gets) and "telegram". Random ids, tokens and times are replaced by stable placeholders.
 */
import { FakeVaultBackend } from "../backend.ts";
import { handleMcpRequest } from "../mcp.ts";
import { handleCardRequest } from "./card-pages.ts";
import { MemoryCardStore, MemoryEntryStore, type CardsDeps } from "./cards.ts";
import type { ClientIdentity } from "./contracts.ts";
import type { GatewayDeps } from "./gateway.ts";
import { Ledger, MemoryLedgerStore } from "./ledger.ts";

export const TRANSCRIPT_SECRET = "transcript typed value 5521 harbor";
const ORIGIN = "https://vault.example.test";
const CLIENT: ClientIdentity = { client_id: "oc_transcript", name: "Claude", kind: "oauth", scopes: ["vault.read", "vault.write"] };

const normalise = (value: unknown): unknown => {
  const seen = new Map<string, string>();
  const stable = (kind: string, raw: string): string => {
    const key = `${kind}:${raw}`;
    if (!seen.has(key)) seen.set(key, `<${kind}${seen.size + 1}>`);
    return seen.get(key) as string;
  };
  const text = JSON.stringify(value)
    .replace(/[0-9a-f]{64}/g, "<hash>")
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, "<uuid>")
    .replace(/"duration_ms":\d+/g, '"duration_ms":0')
    .replace(/vc_[0-9a-f]{32}/g, (m) => stable("card", m))
    .replace(/ve_[0-9a-f]{32}/g, (m) => stable("entry", m))
    .replace(/[A-Za-z0-9_-]{43}/g, (m) => stable("token", m))
    .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, "<time>");
  return JSON.parse(text);
};

export async function runTelegramFlow(env: NodeJS.ProcessEnv): Promise<unknown> {
  const telegram: unknown[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    telegram.push({ url: String(input).replace(/bot[^/]+/, "bot<token>"), method: init?.method, body: JSON.parse(String(init?.body ?? "{}")) });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
  }) as typeof fetch;
  const backend = new FakeVaultBackend();
  const ledgerStore = new MemoryLedgerStore();
  const ledger = new Ledger({ store: ledgerStore });
  const entries = new MemoryEntryStore();
  const cards = new MemoryCardStore();
  const t0 = Date.parse("2026-12-06T12:00:00.000Z");
  const cardsDeps: CardsDeps = { entries, cards, backend, ledger: (input) => ledger.append(input), fetch: fetchImpl, env, now: () => t0 };
  const gw: GatewayDeps = { ledger: (input) => ledger.append(input), rules: [], cards: cardsDeps, env, now: () => t0 };

  const steps: Record<string, unknown> = {};
  const call = async (name: string, args: unknown) => (await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, CLIENT, gw)) as { result: unknown };

  const asked = (await call("entry_request_card", { site: "github.com", account: "echo-bot", kind: "api_key", reason: "need the bot key" })).result as { structuredContent: { data: { card_id: string } } };
  steps.request = asked;
  steps.telegram = telegram;
  const token = /\/card\/([A-Za-z0-9_-]{43})/.exec(JSON.stringify(telegram))?.[1] ?? "";
  const page = await handleCardRequest(new Request(`${ORIGIN}/card/${token}`), token, cardsDeps);
  steps.page_get = { status: page.status, headers: [...page.headers.entries()].sort(), body: await page.text() };
  steps.status_pending = await call("entry_card_status", { card_id: asked.structuredContent.data.card_id });
  const post = await handleCardRequest(
    new Request(`${ORIGIN}/card/${token}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: "null", "sec-fetch-site": "same-origin" },
      body: new URLSearchParams({ secret: TRANSCRIPT_SECRET }).toString(),
    }),
    token,
    cardsDeps,
  );
  steps.page_post = { status: post.status, headers: [...post.headers.entries()].sort(), body: await post.text() };
  const again = await handleCardRequest(new Request(`${ORIGIN}/card/${token}`), token, cardsDeps);
  steps.page_after = { status: again.status, body: await again.text() };
  steps.status_done = await call("entry_card_status", { card_id: asked.structuredContent.data.card_id });
  steps.entry_list = await call("entry_list", { site: "github.com" });
  steps.stored_entries = entries.dumpForTests();
  steps.stored_cards = cards.dumpForTests();
  steps.stored_ledger = (await ledgerStore.scanAscending(0, 1000)).map((r) => {
    const { hash: _h, prev_hash: _p, ...rest } = r as unknown as Record<string, unknown>;
    return rest;
  });
  steps.stored_backend_secret_matches = (await backend.get(`echo_vault_entry_${(steps.stored_entries as Array<{ id: string }>)[0].id}`, "entry", "t")).secret === TRANSCRIPT_SECRET;
  return normalise(steps);
}
