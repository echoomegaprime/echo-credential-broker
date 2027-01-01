/** The page shield in a real Chrome. Skipped where no browser is installed. */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { after, before, describe, it } from "node:test";

const CHROME = [process.env.CHROME_PATH, "/usr/bin/google-chrome", "/usr/bin/chromium", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"].find((p) => p && existsSync(p));
const SHIELD = readFileSync(new URL("./shield.js", import.meta.url), "utf8");
const KEY = "xai-" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lM6";
const PLAIN = "q7" + "W4e9R2t6Y8u1I3o5P0a7S9d2F4g6H8j1".repeat(1);

describe("vault clip: page shield", { skip: CHROME ? false : "no browser" }, () => {
  let browser, server, page;
  before(async () => {
    const { chromium } = await import("playwright");
    browser = await chromium.launch({ executablePath: CHROME, args: ["--no-sandbox"] });
    server = createServer((_q, r) => r.writeHead(200, { "content-type": "text/html" }).end("<!doctype html><h1>API keys</h1><p id=old>team 123e4567-e89b-42d3-a456-426614174000 old hash 9f8e7d6c5b4a39281706f5e4d3c2b1a0</p><div id=box></div>"));
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
  });
  after(async () => {
    await browser?.close();
    server?.close();
  });
  const fresh = async () => {
    await page?.context().close();
    const context = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
    page = await context.newPage();
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    assert.equal(await page.evaluate(SHIELD), "shield on");
    assert.equal(await page.evaluate(SHIELD), "shield on");
  };
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
  const seen = async () => [await page.content(), await page.locator("body").innerText(), await page.locator("body").ariaSnapshot()].join("\n");

  it("hides a key shown as text, and its button hands over the real one", async () => {
    await fresh();
    assert.ok(await page.locator("#echo-vault-copy").isHidden(), "nothing new yet");
    await page.evaluate((k) => (document.querySelector("#box").innerHTML = `<code title="${k}">${k}</code>`), KEY);
    assert.ok(!(await seen()).includes(KEY.slice(4, 16)));
    await page.click("#echo-vault-copy");
    assert.equal(await clipboard(), KEY);
  });

  it("hides a key in a read-only field and a text area", async () => {
    await fresh();
    await page.evaluate((k) => {
      const i = Object.assign(document.createElement("input"), { value: k, readOnly: true });
      const t = Object.assign(document.createElement("textarea"), { value: k });
      document.querySelector("#box").append(i, t);
    }, KEY);
    await page.waitForTimeout(120);
    assert.ok(!(await seen()).includes(KEY.slice(4, 16)));
    assert.ok(!(await page.evaluate(() => [...document.querySelectorAll("input,textarea")].map((e) => e.value).join())).includes("xai-"));
    await page.click("#echo-vault-copy");
    assert.equal(await clipboard(), KEY);
  });

  it("leaves the page's own copy button working", async () => {
    await fresh();
    await page.evaluate((k) => {
      const b = Object.assign(document.createElement("button"), { textContent: "Copy" });
      b.onclick = () => navigator.clipboard.writeText(k);
      document.querySelector("#box").append(b, document.createTextNode(k));
    }, KEY);
    assert.ok(!(await seen()).includes(KEY.slice(4, 16)));
    await page.getByRole("button", { name: "Copy", exact: true }).click();
    assert.equal(await clipboard(), KEY);
  });

  it("takes a key with no known prefix only when it is the one candidate", async () => {
    await fresh();
    await page.evaluate((k) => (document.querySelector("#box").textContent = k), PLAIN);
    assert.ok(!(await seen()).includes(PLAIN));
    assert.ok(await page.locator("#echo-vault-copy").isVisible());
    await page.evaluate(() => (document.querySelector("#old").textContent = "build 0a1b2c3d4e5f60718293a4b5c6d7e8f9"));
    assert.ok(await page.locator("#echo-vault-copy").isHidden(), "two candidates: no guessing");
  });

  it("ignores a click made by a script, and keeps the key out of reach of the page's globals", async () => {
    await fresh();
    await page.evaluate((k) => (document.querySelector("#box").textContent = k), KEY);
    await page.evaluate(() => navigator.clipboard.writeText("before"));
    await page.evaluate(() => document.querySelector("#echo-vault-copy").click());
    assert.equal(await clipboard(), "before");
    const globals = await page.evaluate(() => Object.keys(window).map((n) => { try { return String(window[n]); } catch { return ""; } }).join("\n"));
    assert.ok(!globals.includes("xai-"));
  });
});
