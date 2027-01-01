/**
 * The transfer against the REAL import handlers (in memory), the HTTP side and
 * the input rules. Fake keys are assembled at run time so none sits in the repo.
 */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";
import { FakeVaultBackend } from "../../src/lib/vault/backend.ts";
import { MemoryApprovalStore } from "../../src/lib/vault/v2/approvals.ts";
import { MemoryCardStore, MemoryEntryStore } from "../../src/lib/vault/v2/cards.ts";
import { handleImportBegin, handleImportFinish, handleImportSubmit } from "../../src/lib/vault/v2/node-import.ts";
import { MemoryRateLimitStore } from "../../src/lib/vault/v2/rate-limit-store.ts";
import { notAKey } from "./shapes.mjs";
import { ClipInputError, readRequest, transfer } from "./transfer.mjs";
import { createDesk, createHandler } from "./vault-clip.mjs";

const KEY = "xai-" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lM6";
const KEY2 = "xai-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8";
const ENV = { ECHO_VAULT_APPROVAL_HMAC_KEY: "test-only-approval-hmac-key-0123456789abcdef", ECHO_VAULT_APPROVER_TELEGRAM_ID: "424242", ECHO_VAULT_PUBLIC_URL: "https://vault.example.test/" };
const ask = (over = {}) => readRequest({ site: "x.ai", account: "phone-agent", ...over });

/** A clipboard that will receive `copies` one after the other. */
function fakeClip(copies, current = null) {
  const c = {
    current,
    keepOpen: false,
    closed: false,
    next: async () => (copies.length > 0 ? (c.current = copies.shift()) : null),
    now: async () => c.current,
    clear: async () => ((c.current = null), true),
    put: async (v) => ((c.current = v), true),
    close: () => void (c.closed = true),
  };
  return c;
}

function world(decision = "approved", hooks = {}) {
  const clock = { t: Date.parse("2027-01-01T18:00:00.000Z") };
  const store = new MemoryApprovalStore();
  const w = { clock, prompts: [], bodies: [], states: [], entries: new MemoryEntryStore(), ledger: [] };
  const deps = {
    entries: w.entries,
    cards: new MemoryCardStore(),
    backend: new FakeVaultBackend(),
    ledger: async (row) => void w.ledger.push(row),
    env: ENV,
    now: () => clock.t,
    limits: new MemoryRateLimitStore(),
    approvals: { store, env: ENV, ledger: async () => undefined, notify: async ({ record }) => void w.prompts.push(record) },
  };
  const handlers = { begin: handleImportBegin, submit: handleImportSubmit, finish: handleImportFinish };
  w.env = {
    vault: "https://vault.example.test",
    node: "quench",
    now: () => clock.t,
    sleep: async (ms) => {
      clock.t += ms;
      if (decision && w.prompts.length > 0) await store.decide(w.prompts.at(-1).id, decision, "424242", new Date(clock.t).toISOString());
    },
    onState: (s) => w.states.push(s),
    fetch: async (url, init) => {
      const path = url.split("/").pop();
      const before = await hooks.before?.(path, w);
      if (before) return before;
      const res = await handlers[path](new Request(url, { method: init.method, headers: init.headers, body: init.body }), deps);
      await hooks.after?.(path, w, res);
      w.bodies.push({ path, body: JSON.parse(init.body) });
      return res;
    },
  };
  return w;
}
const noKey = (...values) => {
  for (const v of values) assert.ok(!/xai-[A-Za-z0-9]/.test(JSON.stringify(v)), "a key leaked");
};
const rows = async (w) => (await w.entries.list({})).map((e) => `${e.site}/${e.account}/${e.kind}`);

describe("vault clip: transfer", () => {
  it("stores the next copied key under the approved name and shows it to nobody", async () => {
    const w = world();
    const clip = fakeClip([KEY]);
    const last = await transfer(ask(), { ...w.env, clip });
    assert.deepEqual(last, { state: "stored", site: "x.ai", account: "phone-agent" });
    assert.deepEqual(w.states.map((s) => s.state), ["armed", "waiting_for_owner", "stored"]);
    assert.equal(clip.current, null);
    assert.match(w.prompts[0].summary, /^Store one key copied on node quench as x\.ai, account phone-agent\. Pairing code [0-9A-F]{6}\./);
    assert.ok(w.prompts[0].summary.includes(w.states[1].pairing_code));
    assert.equal(w.states[1].prompt_names_entry, true);
    assert.deepEqual(await rows(w), ["x.ai/phone-agent/api_key"]);
    noKey(w.states, w.prompts, w.ledger, await w.entries.list({}));
  });

  it("does not send the key before the owner has said yes, and never after a no", async () => {
    const w = world("denied");
    const clip = fakeClip([KEY]);
    assert.deepEqual(await transfer(ask(), { ...w.env, clip }), { state: "denied" });
    assert.deepEqual(await rows(w), []);
    assert.equal(clip.current, null);
    assert.ok(w.bodies.length > 1);
    noKey(w.states, w.bodies);
  });

  it("leaves everything that is not the key alone", async () => {
    const w = world();
    const clip = fakeClip(["lunch at noon?", "sk-" + "a1".repeat(20), KEY]);
    assert.equal((await transfer(ask(), { ...w.env, clip })).state, "stored");
    const none = fakeClip(["my private note 123 and more"]);
    const w2 = world();
    const tick = { ...w2.env, clip: { ...none, next: async (ms) => ((w2.clock.t += ms), "my private note 123 and more") } };
    const last = await transfer(ask(), tick);
    assert.equal(last.state, "nothing_copied");
    assert.equal(last.ignored_copies, 1);
    assert.equal(w2.prompts.length, 0);
    assert.ok(!JSON.stringify(w2.states).includes("private"));
  });

  it("gives the only copy back when the name is taken or nobody answers", async () => {
    const w = world();
    assert.equal((await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) })).state, "stored");
    const clip = fakeClip([KEY2]);
    const taken = await transfer(ask(), { ...w.env, clip, putBackMs: 5 });
    assert.equal(taken.state, "name_taken");
    assert.equal(taken.key_on_clipboard, true);
    assert.equal(clip.current, KEY2);
    await new Promise((r) => setTimeout(r, 40).ref());
    assert.equal(clip.current, null, "wiped again later");
    assert.ok(clip.closed);

    const quiet = world(null);
    const c2 = fakeClip([KEY]);
    assert.equal((await transfer(ask(), { ...quiet.env, clip: c2, putBackMs: 5 })).state, "expired");
    noKey(w.states, quiet.states);
  });

  it("keeps the key on the clipboard when the vault cannot be asked", async () => {
    const w = world("approved", { before: () => { throw new Error(`connect failed ${KEY}`); } });
    const clip = fakeClip([KEY]);
    assert.deepEqual(await transfer(ask(), { ...w.env, clip }), { state: "failed", error: "vault_unreachable", key_on_clipboard: true });
    assert.equal(clip.current, KEY);
  });

  it("says so when the vault's answer was lost after it may have stored the key", async () => {
    let lost = false;
    const w = world("approved", { after: async (path, w, res) => { if (path === "submit" && w.bodies.at(-1)?.path === "submit" && res.status === 200 && !lost && (await w.entries.list({})).length > 0) { lost = true; throw new Error("reset"); } } });
    assert.equal((await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) })).state, "check_vault");
    assert.deepEqual(await rows(w), ["x.ai/phone-agent/api_key"]);
  });

  it("works with a vault that does not know named entries yet, and says the prompt is general", async () => {
    const w = world();
    const inner = w.env.fetch;
    w.env.fetch = (url, init) => {
      const { target: _t, ...old } = JSON.parse(init.body);
      if (old.items?.length === 0) return Response.json({ ok: false, error: "invalid_request" }, { status: 400 });
      return inner(url, { ...init, body: JSON.stringify(old) });
    };
    assert.equal((await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) })).state, "stored");
    assert.equal(w.states[1].prompt_names_entry, false);
    assert.deepEqual(await rows(w), ["x.ai/phone-agent/api_key"]);
    const again = await transfer(ask(), { ...w.env, clip: fakeClip([KEY2]) });
    assert.equal(again.state, "stored");
    assert.match(again.stored_as, /^phone-agent-[0-9a-f]{8}$/);
  });

  it("the same key twice is one entry", async () => {
    const w = world();
    await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) });
    assert.equal((await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) })).state, "already_stored");
    assert.equal((await transfer(ask({ account: "other" }), { ...w.env, clip: fakeClip([KEY]) })).state, "already_stored");
    assert.deepEqual(await rows(w), ["x.ai/phone-agent/api_key"]);
  });

  it("a preview stores nothing", async () => {
    const w = world();
    assert.equal((await transfer(ask({ preview: true }), { ...w.env, clip: fakeClip([KEY]) })).state, "preview_ok");
    assert.deepEqual(await rows(w), []);
  });
});

describe("vault clip: the vault keeps to the approved name", () => {
  const submitAs = async (change) => {
    const w = world();
    const inner = w.env.fetch;
    w.env.fetch = (url, init) => {
      const body = JSON.parse(init.body);
      if (url.endsWith("submit") && body.items.length > 0) change(body);
      return inner(url, { ...init, body: JSON.stringify(body) });
    };
    const last = await transfer(ask(), { ...w.env, clip: fakeClip([KEY]), putBackMs: 1 });
    return { last, rows: await rows(w) };
  };
  it("refuses another account, another site and another target", async () => {
    for (const change of [
      (b) => (b.items[0].key_name = "owner"),
      (b) => (b.items[0].provider = "github.com"),
      (b) => (b.target = { site: "x.ai", account: "owner" }),
      (b) => delete b.target,
    ]) {
      const r = await submitAs(change);
      assert.equal(r.last.state, "failed");
      assert.deepEqual(r.rows, []);
    }
  });
  it("refuses a target it could not show in full", async () => {
    const good = { node: "quench", planned: 1, apply: true, include_generic: false, session_hash: "a".repeat(64) };
    for (const target of [null, [], "x.ai", { site: "x.ai" }, { site: "https://x.ai/", account: "a1" }, { site: "X.AI", account: "a1" }, { site: "x.ai", account: "A B" }, { site: "x.ai", account: `a${"b".repeat(60)}` }]) {
      const w = world();
      const res = await w.env.fetch("https://v.test/api/import/begin", { method: "POST", headers: {}, body: JSON.stringify({ ...good, target }) });
      assert.equal(res.status, 400);
      assert.equal(w.prompts.length, 0);
    }
    const w = world();
    const two = await w.env.fetch("https://v.test/api/import/begin", { method: "POST", headers: {}, body: JSON.stringify({ ...good, planned: 2, target: { site: "x.ai", account: "a1" } }) });
    assert.equal(two.status, 400);
  });
});

describe("vault clip: input", () => {
  it("has no place to put a key", () => {
    for (const bad of [{ key: KEY }, { secret: KEY }, { account: KEY.toLowerCase() }, { site: "www.x.ai" }, { site: "x" }, { wait_seconds: 9999 }, { wait_seconds: 1.5 }, { take_current: "yes" }]) {
      assert.throws(() => ask(bad), (err) => err instanceof ClipInputError && !err.message.includes("xai-"));
    }
    assert.throws(() => readRequest(null), ClipInputError);
  });
  it("knows a key from other text", () => {
    assert.equal(notAKey(KEY, "x.ai"), null);
    assert.equal(notAKey(KEY, "openai.com"), "key_of_another_service");
    assert.equal(notAKey("Abcdef1234567890abcd", "example.com"), null);
    for (const t of ["short1", "two words 1234567890 abcd", "https://x.ai/keys/12345678", "me123456789@example.com", "C:\\Users\\me\\key12345.txt", "onlyletters".repeat(3), "1".repeat(30)]) {
      assert.equal(notAKey(t, "example.com"), "not_a_key", t);
    }
    assert.equal(notAKey("123e4567-e89b-42d3-a456-426614174000", "example.com"), "looks_like_an_id");
  });
});

describe("vault clip: the HTTP side", () => {
  async function serve(allow, clip, w = world()) {
    const desk = createDesk({ ...w.env, onState: undefined, openClipboard: async () => clip });
    const server = createServer(createHandler(desk, new Set(allow)));
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const post = async (path, body, headers = {}) => {
      const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
      return { status: res.status, json: await res.json() };
    };
    return { post, w, stop: () => server.close() };
  }
  it("starts armed, runs one at a time, and reports states only", async () => {
    let copy;
    const clip = fakeClip([]);
    clip.next = () => new Promise((r) => (copy = r));
    const s = await serve(["127.0.0.1"], clip);
    try {
      const started = await s.post("/clip/start", { site: "x.ai", account: "phone-agent" });
      assert.equal(started.json.state, "armed");
      assert.equal((await s.post("/clip/start", { site: "x.ai", account: "b2" })).json.error, "busy");
      copy(KEY);
      let view;
      for (let i = 0; i < 100 && !view?.json.final; i++) {
        await new Promise((r) => setTimeout(r, 5));
        view = await s.post("/clip/status", { transfer_id: started.json.transfer_id });
        noKey(view);
      }
      assert.equal(view.json.state, "stored");
      assert.ok(clip.closed);
      assert.equal((await s.post("/clip/status", { transfer_id: "clip_other" })).json.error, "transfer_not_found");
    } finally {
      s.stop();
    }
  });
  it("answers the gate only, and never a web page", async () => {
    const no = await serve(["100.113.87.107"], fakeClip([KEY]));
    assert.equal((await no.post("/clip/start", { site: "x.ai", account: "a1" })).status, 403);
    no.stop();
    const s = await serve(["127.0.0.1"], fakeClip([KEY]));
    try {
      assert.equal((await s.post("/clip/start", { site: "x.ai", account: "a1" }, { origin: "https://evil.example" })).status, 403);
      assert.equal((await s.post("/nope", {})).status, 404);
      assert.equal((await s.post("/clip/start", "{")).status, 400);
      const bad = await s.post("/clip/start", { site: "x.ai", account: "a1", secret: KEY });
      assert.equal(bad.status, 400);
      noKey(bad);
      assert.equal((await s.post("/clip/start", "x".repeat(5000))).status, 413);
      assert.equal(s.w.prompts.length, 0);
    } finally {
      s.stop();
    }
  });
});
