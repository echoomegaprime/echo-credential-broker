#!/usr/bin/env node
// library-first: echo.functions.search → no existing impl found (2027-01-01); reuses the import channel (node-import.ts)
/**
 * ECHO Vault clip: moves a key somebody copied into the vault without showing it
 * to the agent that asked. See docs/ops/vault-clip.md.
 *
 *   node vault-clip.mjs run --site x.ai --account phone-agent [--wait 90] [--now] [--preview]
 *        one transfer; prints one JSON state per line
 *   node vault-clip.mjs serve --listen <ip>:<port> --allow <ip>[,<ip>]
 *        the HTTP side of the SDK caps echo.vault.clip_in / clip_status / clip_cancel
 *
 * Windows, in the owner's own desktop session (that is where the clipboard is).
 * Zero dependencies, Node >= 20.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ClipInputError, readRequest, transfer } from "./transfer.mjs";

/** Fixed: an agent must not be able to point a transfer at another address. */
const VAULT = "https://credbroker.echo-op.com";
const HERE = dirname(fileURLToPath(import.meta.url));

/** Helpers that are still running. When this program is asked to stop, each one wipes a key that is ours. */
const open = new Set();
export function stopOnSignal(exit = (c) => process.exit(c)) {
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"]) {
    process.once(signal, () => {
      for (const end of open) end();
      setTimeout(() => exit(1), 1000);
    });
  }
}

/**
 * The helper process that holds the clipboard. One answer per command, in order.
 * A command that is not answered in time ends the helper, so a late answer can
 * never be taken for the next one.
 */
export async function openClipboard(command = "powershell.exe", args = ["-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-File", join(HERE, "clipboard.ps1")], limits = { ready: 30_000, answer: 10_000 }) {
  const child = spawn(command, args, { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  const waiting = [];
  let closed = false;
  const end = () => child.stdin.end();
  open.add(end);
  const fail = () => {
    closed = true;
    open.delete(end);
    for (const w of waiting.splice(0)) w.reject(new Error("clipboard_closed"));
  };
  child.on("error", fail);
  child.on("exit", fail);
  child.stdin.on("error", fail);
  createInterface({ input: child.stdout }).on("line", (line) => waiting.shift()?.resolve(line));
  const reply = (ms) =>
    new Promise((resolve, reject) => {
      if (closed) return reject(new Error("clipboard_closed"));
      const timer = setTimeout(() => {
        fail();
        // Ends its input first: a helper that still listens then wipes a key that is ours.
        child.stdin.end();
        setTimeout(() => child.kill(), 1000).unref();
      }, ms);
      const settle = (fn) => (value) => {
        clearTimeout(timer);
        fn(value);
      };
      waiting.push({ resolve: settle(resolve), reject: settle(reject) });
    });
  const ask = (line, ms = limits.answer) => {
    const answer = reply(ms);
    if (!closed) child.stdin.write(`${line}\n`);
    return answer;
  };
  const text = (line) => {
    if (line === "none") return null;
    if (!line.startsWith("text ")) throw new Error("clipboard_error");
    return Buffer.from(line.slice(5), "base64").toString("utf8");
  };
  const clip = {
    keepOpen: false,
    wipeTimer: null,
    next: async (ms) => text(await ask(`next ${Math.round(ms)}`, ms + limits.answer)),
    now: async () => text(await ask("now")),
    clear: async () => (await ask("clear")) === "ok",
    hold: async () => (await ask("hold")) === "ok",
    put: async (value) => (await ask(`put ${Buffer.from(value, "utf8").toString("base64")}`)) === "ok",
    /** Ends the helper and leaves the clipboard as it is. */
    close: () => {
      if (closed) return;
      fail();
      clearTimeout(clip.wipeTimer);
      child.stdin.end("exit\n");
      setTimeout(() => child.kill(), 1000).unref();
    },
  };
  if ((await reply(limits.ready)) !== "ready") {
    clip.close();
    throw new Error("clipboard_error");
  }
  return clip;
}

export function nodeName(raw) {
  return String(raw ?? "").toLowerCase().split(".")[0].replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "node";
}

const FINAL = new Set(["stored", "preview_ok", "already_stored", "name_taken", "check_vault", "denied", "expired", "nothing_copied", "cancelled", "failed"]);
const again = (s) => (s.key_on_clipboard ? "The key is on the clipboard for 10 minutes: start again with take_current true." : "The key is not on the clipboard: copy it again after the next start.");
const NEXT = {
  armed: () => "Click the shield's \"Copy key to Vault\" button, or the page's own Copy button, now. Do not read or screenshot the page.",
  waiting_for_owner: () => "Tell the owner the pairing code. He approves on Telegram only if it matches.",
  nothing_copied: () => "No key was copied in time. Start again and copy it after the state is armed.",
  name_taken: (s) => `The Vault already has another key with that name. Use another account. ${again(s)}`,
  expired: (s) => `Nobody approved in time. ${again(s)}`,
  failed: (s) => (s.key_on_clipboard === undefined ? "Nothing was taken." : again(s)),
  check_vault: () => "The Vault's answer was lost, so the key may or may not be stored. Look for the entry with entry_list before trying again.",
  denied: () => "The owner said no. Do not ask again.",
};
export const withNext = (state) => (NEXT[state.state] ? { ...state, next: NEXT[state.state](state) } : state);

/** One transfer at a time: there is only one clipboard. */
export function createDesk(env) {
  let current = null;
  /** The last helper that gave a key back and still has to wipe it. */
  let kept = null;
  const view = (t) => ({ ok: true, transfer_id: t.id, site: t.req.site, account: t.req.account, final: FINAL.has(t.state.state), ...withNext(t.state) });
  return {
    async start(raw) {
      const req = readRequest(raw);
      if (current && !FINAL.has(current.state.state)) return { ok: false, error: "busy", transfer_id: current.id, state: current.state.state };
      const t = { id: `clip_${randomBytes(8).toString("hex")}`, req, state: { state: "arming" }, clip: null, aborted: false };
      current = t;
      const armed = new Promise((resolve) => {
        const onState = (state) => {
          t.state = state;
          resolve();
        };
        void (async () => {
          try {
            // A key given back earlier: this start may take it, otherwise it is wiped now. The old helper
            // keeps its own timer, so the key is wiped in the end even if this start does not take it.
            if (kept && !req.takeCurrent) {
              await kept.clear().catch(() => false);
              kept.close();
              kept = null;
            }
            t.clip = await env.openClipboard();
            if (t.aborted) onState({ state: "cancelled" });
            else await transfer(req, { ...env, clip: t.clip, onState, aborted: () => t.aborted });
          } catch {
            onState({ state: "failed", error: "clipboard_unavailable" });
          }
          if (t.clip?.keepOpen) kept = t.clip;
          else t.clip?.close();
        })();
      });
      await armed;
      return view(t);
    },
    status(raw) {
      if (!current || (raw?.transfer_id !== undefined && raw.transfer_id !== current.id)) return { ok: false, error: "transfer_not_found" };
      return view(current);
    },
    cancel(raw) {
      if (!current || raw?.transfer_id !== current.id) return { ok: false, error: "transfer_not_found" };
      if (FINAL.has(current.state.state)) return view(current);
      current.aborted = true;
      if (current.state.state === "armed") current.clip?.close();
      return { ok: true, transfer_id: current.id, state: "cancelling" };
    },
  };
}

const plainIp = (ip) => String(ip ?? "").replace(/^::ffff:/, "");

export function createHandler(desk, allow) {
  const routes = { "/clip/start": desk.start, "/clip/status": desk.status, "/clip/cancel": desk.cancel };
  return async (req, res) => {
    const send = (status, body) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(body));
    };
    // Only the gate's own address, and never a browser page.
    if (!allow.has(plainIp(req.socket.remoteAddress)) || req.headers.origin !== undefined) return send(403, { ok: false, error: "forbidden" });
    const route = Object.hasOwn(routes, req.url) ? routes[req.url] : null;
    if (!route) return send(404, { ok: false, error: "not_found" });
    if (req.method !== "POST") return send(405, { ok: false, error: "method_not_allowed" });
    try {
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 2048) return send(413, { ok: false, error: "request_too_large" });
        chunks.push(chunk);
      }
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      } catch {
        return send(400, { ok: false, error: "invalid_json" });
      }
      return send(200, await route(body));
    } catch (err) {
      if (err instanceof ClipInputError) return send(400, { ok: false, error: "invalid_arguments", detail: err.message });
      return send(500, { ok: false, error: "internal" });
    }
  };
}

function flags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (name === "--now" || name === "--preview") out[name.slice(2)] = true;
    else if (["--site", "--account", "--wait", "--listen", "--allow"].includes(name) && argv[i + 1] !== undefined) out[name.slice(2)] = argv[++i];
    else throw new ClipInputError("unknown or incomplete argument");
  }
  return out;
}

async function main([command, ...rest]) {
  const opts = flags(rest);
  stopOnSignal();
  const env = { vault: VAULT, node: nodeName(hostname()), fetch: globalThis.fetch, openClipboard };
  if (command === "serve") {
    const [, host, port] = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$/.exec(opts.listen ?? "") ?? [];
    const allow = new Set((opts.allow ?? "").split(",").filter((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)));
    if (!host || host === "0.0.0.0" || allow.size === 0) throw new ClipInputError("serve needs --listen <one address>:<port> and --allow <address>");
    createServer(createHandler(createDesk(env), allow)).listen(Number(port), host, () => process.stdout.write(`${JSON.stringify({ ok: true, listening: `${host}:${port}` })}\n`));
    return;
  }
  if (command !== "run") throw new ClipInputError("use run or serve");
  const req = readRequest({ site: opts.site, account: opts.account, wait_seconds: Number(opts.wait ?? 90), take_current: opts.now === true, preview: opts.preview === true });
  const clip = await openClipboard();
  const last = await transfer(req, { ...env, clip, onState: (s) => process.stdout.write(`${JSON.stringify(withNext(s))}\n`) });
  if (!clip.keepOpen) clip.close();
  process.exitCode = ["stored", "preview_ok", "already_stored"].includes(last.state) ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((err) => {
    process.stdout.write(`${JSON.stringify({ ok: false, error: err instanceof ClipInputError ? err.message : "run_failed" })}\n`);
    process.exitCode = 1;
  });
}
