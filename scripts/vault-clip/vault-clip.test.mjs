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
import { registerSecretForRedaction } from "../../src/lib/vault/redaction.ts";
import { createDesk, createHandler, openClipboard, withNext } from "./vault-clip.mjs";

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
    hold: async () => true,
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
    assert.deepEqual(w.states.map((s) => s.state), ["armed", "asking_owner", "waiting_for_owner", "stored"]);
    assert.equal(clip.current, null);
    assert.match(w.prompts[0].summary, /^Store one key copied on node quench as x\.ai, account phone-agent\. Pairing code [0-9A-F]{6}\./);
    assert.ok(w.prompts[0].summary.includes(w.states[2].pairing_code));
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
    assert.deepEqual(await transfer(ask(), { ...w.env, clip, putBackMs: 20 }), { state: "failed", error: "vault_unreachable", key_on_clipboard: true });
    assert.equal(clip.current, KEY);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(clip.current, null, "wiped later");
  });

  it("never says 'not stored' when the vault may have stored it", async () => {
    const answers = {
      "connection lost": () => { throw new Error("reset"); },
      "502 from the tunnel": () => new Response("<html>bad gateway</html>", { status: 502 }),
      "a cut-off answer": () => new Response('{"ok":true,"ent', { status: 200 }),
    };
    for (const [name, answer] of Object.entries(answers)) {
      for (const always of [false, true]) {
        const w = world();
        const inner = w.env.fetch;
        let lost = 0;
        w.env.fetch = async (url, init) => {
          const res = await inner(url, init);
          const sent = url.endsWith("submit") && JSON.parse(init.body).items.length > 0;
          return sent && (always || lost++ === 0) ? answer() : res;
        };
        const last = await transfer(ask(), { ...w.env, clip: fakeClip([KEY]), putBackMs: 1 });
        assert.equal(last.state, "check_vault", `${name}, always: ${always}`);
        assert.deepEqual(await rows(w), ["x.ai/phone-agent/api_key"]);
      }
    }
  });

  it("does not use a vault that would not name the entry to the owner", async () => {
    const w = world();
    const inner = w.env.fetch;
    w.env.fetch = (url, init) => {
      const { target: _t, ...old } = JSON.parse(init.body);
      return inner(url, { ...init, body: JSON.stringify(old) });
    };
    const clip = fakeClip([KEY]);
    assert.deepEqual(await transfer(ask(), { ...w.env, clip, putBackMs: 1 }), { state: "failed", error: "vault_too_old", key_on_clipboard: true });
    noKey(w.bodies);
    assert.deepEqual(await rows(w), []);
  });

  it("sends the key once, after the yes", async () => {
    const w = world();
    await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) });
    const submits = w.bodies.filter((b) => b.path === "submit").map((b) => b.body.items.length);
    assert.deepEqual(submits, [0, 0, 1]);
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
    const clip = fakeClip([KEY]);
    assert.equal((await transfer(ask({ preview: true }), { ...w.env, clip, putBackMs: 20 })).state, "preview_ok");
    assert.equal(clip.current, KEY, "the only copy is given back");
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
      assert.ok(["failed", "cancelled"].includes(r.last.state), r.last.state);
      assert.deepEqual(r.rows, []);
    }
  });
  it("does not tell a stranger whether a guess matches a secret this process has seen", async () => {
    const seen = "hunter2hunter2";
    registerSecretForRedaction(seen);
    for (const path of ["begin", "submit"]) {
      const probe = async (account) => {
        const w = world();
        const body = { node: "quench", planned: 1, apply: true, include_generic: false, session_hash: "a".repeat(64), approval_id: "none", items: [], target: { site: "x.ai", account } };
        const res = await w.env.fetch(`https://v.test/api/import/${path}`, { method: "POST", headers: { authorization: `Bearer ${"b".repeat(43)}` }, body: JSON.stringify(body) });
        return { status: res.status, keys: Object.keys(await res.json()) };
      };
      assert.deepEqual(await probe(seen), await probe("hunter3hunter3"));
    }
  });
  it("refuses a target it could not show in full", async () => {
    const good = { node: "quench", planned: 1, apply: true, include_generic: false, session_hash: "a".repeat(64) };
    for (const target of [null, [], "x.ai", { site: "x.ai" }, { site: "https://x.ai/", account: "a1" }, { site: "X.AI", account: "a1" }, { site: "x.ai", account: "A B" }, { site: "x.ai", account: `a${"b".repeat(60)}` }, { site: "x.ai", account: "sk-abc" }, { site: "x.ai", account: "team.sk-abcdefghijkl12" }, { site: `${"a".repeat(60)}.${"b".repeat(30)}.com`, account: "a1" }]) {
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
    for (const [t, site] of [["sk-" + "0a1b2c3d".repeat(4), "deepseek.com"], ["sk_" + "live_" + "a1B2c3D4e5F6g7H8", "clerk.com"], ["whsec_" + "a1B2c3D4e5F6g7H8i9J0", "resend.com"], [KEY, "console.x.ai"], ["sk-" + "a1".repeat(20), "platform.openai.com"]]) {
      assert.equal(notAKey(t, site), null, site);
    }
    assert.equal(notAKey(`RESEND_API_KEY=re_${"a1B2".repeat(6)}`, "resend.com"), "not_a_key");
    assert.equal(notAKey(`${"qL8vT2xPz9Rk4WmYc7Hd".repeat(2)}==`, "example.com"), null);
    for (const account of ["echo-production-key-2", "desk-phone", "task_1"]) assert.equal(ask({ site: "example.com", account }).account, account);
    assert.throws(() => ask({ account: "team.sk-abcdefghijkl12" }), ClipInputError);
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
  it("a key given back is wiped by the next start, unless that start takes it", async () => {
    for (const takeCurrent of [false, true]) {
      const w = world("approved");
      await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) });
      const first = fakeClip([KEY2]);
      const second = fakeClip([]);
      const clips = [first, second];
      const desk = createDesk({ ...w.env, onState: undefined, openClipboard: async () => clips.shift() });
      const until = async () => {
        let v;
        do {
          await new Promise((r) => setTimeout(r, 5));
          v = desk.status({});
        } while (!v.final);
        return v;
      };
      await desk.start({ site: "x.ai", account: "phone-agent" });
      const taken = await until();
      assert.equal(taken.state, "name_taken");
      assert.match(taken.next, /take_current true/);
      assert.equal(first.current, KEY2);
      second.current = KEY2;
      second.next = () => new Promise(() => undefined);
      await desk.start({ site: "x.ai", account: "second", take_current: takeCurrent, wait_seconds: 5 });
      if (takeCurrent) {
        assert.equal((await until()).state, "stored");
        assert.ok(!first.closed, "the first helper keeps its own timer");
      } else {
        assert.equal(first.current, null);
        assert.ok(first.closed);
      }
      clearTimeout(first.wipeTimer);
    }
    assert.match(withNext({ state: "name_taken", key_on_clipboard: false }).next, /copy it again/);
  });

  it("cancel while the owner is being asked gives the key back and sends nothing", async () => {
    const w = world(null);
    const clip = fakeClip([KEY]);
    const inner = w.env.fetch;
    const slow = createDesk({ ...w.env, putBackMs: 50, openClipboard: async () => clip, fetch: async (url, init) => { slow.cancel({ transfer_id: slow.status({}).transfer_id }); return inner(url, init); } });
    await slow.start({ site: "x.ai", account: "phone-agent" });
    let v;
    do {
      await new Promise((r) => setTimeout(r, 5));
      v = slow.status({});
    } while (!v.final);
    assert.equal(v.state, "cancelled");
    assert.equal(v.key_on_clipboard, true);
    assert.equal(clip.current, KEY);
    noKey(w.bodies);
    await new Promise((r) => setTimeout(r, 90));
    assert.equal(clip.current, null);
  });

  it("cancel in the moment of the yes still stores nothing", async () => {
    const w = world();
    const clip = fakeClip([KEY]);
    const inner = w.env.fetch;
    let stop = false;
    w.env.fetch = async (url, init) => {
      const res = await inner(url, init);
      if (url.endsWith("submit") && res.status === 200) stop = true;
      return res;
    };
    assert.equal((await transfer(ask(), { ...w.env, clip, putBackMs: 1, aborted: () => stop })).state, "cancelled");
    assert.deepEqual(await rows(w), []);
  });

  it("a key given back is still wiped after a start that did not take it", async () => {
    const w = world();
    await transfer(ask(), { ...w.env, clip: fakeClip([KEY]) });
    const first = fakeClip([KEY2]);
    const third = fakeClip([]);
    third.next = () => new Promise(() => undefined);
    const clips = [first, fakeClip([], "not a key"), third];
    const desk = createDesk({ ...w.env, onState: undefined, openClipboard: async () => clips.shift() });
    const run = async (raw) => {
      await desk.start(raw);
      while (!desk.status({}).final) await new Promise((r) => setTimeout(r, 5));
      return desk.status({}).state;
    };
    assert.equal(await run({ site: "x.ai", account: "phone-agent" }), "name_taken");
    assert.equal(await run({ site: "x.ai", account: "b2", take_current: true }), "nothing_copied");
    assert.equal(first.current, KEY2);
    await desk.start({ site: "x.ai", account: "b3" });
    assert.equal(first.current, null);
    clearTimeout(first.wipeTimer);
  });

  it("a helper that hangs is ended, and the next start works", async () => {
    const limits = { ready: 150, answer: 150 };
    await assert.rejects(openClipboard(process.execPath, ["-e", "setInterval(()=>{},1000)"], limits), /clipboard_closed/);
    const mute = await openClipboard(process.execPath, ["-e", "console.log('ready');process.stdin.resume();setTimeout(()=>console.log('ok'),400)"], limits);
    await assert.rejects(mute.clear(), /clipboard_closed/);
    await new Promise((r) => setTimeout(r, 400));
    await assert.rejects(mute.clear(), /clipboard_closed/, "a late answer is never used");
    let n = 0;
    const w = world();
    const desk = createDesk({ ...w.env, onState: undefined, openClipboard: async () => { if (n++ === 0) throw new Error("clipboard_closed"); return fakeClip([KEY]); } });
    assert.equal((await desk.start({ site: "x.ai", account: "a1" })).error, "clipboard_unavailable");
    assert.equal((await desk.start({ site: "x.ai", account: "a1" })).ok, true);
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
