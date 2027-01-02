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
      const t = Object.assign(document.createElement("textarea"), { value: k, readOnly: true });
      document.querySelector("#box").append(i, t);
    }, KEY);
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

  const put = (html) => page.evaluate((h) => (document.querySelector("#box").innerHTML = h), html);
  const button = () => page.locator("#echo-vault-copy");
  const handedOver = async () => {
    await button().click();
    return clipboard();
  };

  it("hides a key next to a web address, in a sample line, and with a full stop after it", async () => {
    const samples = [
      `curl https://api.x.ai/v1/models -H "Authorization: Bearer ${KEY}"`,
      `https://example.com/?key=${KEY}&x=1`,
      `XAI_API_KEY=${KEY}`,
      `Your token is ${KEY}.`,
      `{"key":"${KEY}"}`,
    ];
    for (const sample of samples) {
      await fresh();
      await page.evaluate((t) => (document.querySelector("#box").textContent = t), sample);
      assert.ok(!(await seen()).includes(KEY.slice(4, 16)), sample);
      assert.equal(await handedOver(), KEY, sample);
    }
  });

  it("hands over the whole secret key, never a public, shortened or half one", async () => {
    const telegram = "1234567890:" + "AAE" + "h9Gk2Lm4Np6Qr8St0Uv1Wx3Yz5Ab7Cd9E";
    await fresh();
    await put(`<p>${telegram}</p>`);
    assert.equal(await handedOver(), telegram);

    const secret = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0";
    await fresh();
    await put(`<p>${secret}</p><p>${"pk_" + "live_" + "z9Y8x7W6v5U4t3S2r1Q0"}</p>`);
    assert.equal(await handedOver(), secret);

    await fresh();
    await put(`<p>${KEY}</p><p>xai-aB3dE6gH9jK2m...3lM6</p><p>risk-assessment-overview-2027</p>`);
    assert.equal(await handedOver(), KEY);
    assert.match(await page.locator("#box").innerText(), /risk-assessment-overview-2027/);

    await fresh();
    await put(`<p>${KEY}</p><p>${KEY.replace("aB3", "zZ9")}</p>`);
    assert.ok(await button().isHidden(), "two keys: no guessing");
  });

  it("leaves the page's forms alone", async () => {
    await fresh();
    const token = "Zx8Yw7Vu6Ts5Rq4Po3Nm2Lk1Ji0Hg9Fe8";
    await put(`<form><input type=hidden name=csrf value="${token}"><textarea name="g-recaptcha-response"></textarea><input name=label></form>`);
    await page.evaluate((t) => (document.querySelector("textarea").value = t), token);
    await page.fill("input[name=label]", "echo-phone-agent-2027-01-01a");
    await page.waitForTimeout(250);
    const form = await page.evaluate(() => Object.fromEntries(new FormData(document.querySelector("form"))));
    assert.deepEqual(form, { csrf: token, "g-recaptcha-response": token, label: "echo-phone-agent-2027-01-01a" });
    assert.equal(await page.locator("input[name=csrf]").getAttribute("type"), "hidden");
    assert.ok(await button().isHidden());
  });

  it("hides copies in attributes, late shadow roots, and a field set by a script, at once", async () => {
    await fresh();
    await put(`<clipboard-copy value="${KEY}" data-key="${KEY}"></clipboard-copy><span data-x="${PLAIN}"></span><div id=host></div><input id=f readonly>`);
    const now = await page.evaluate(
      ([k, p]) => {
        document.querySelector("#f").value = k;
        document.querySelector("#host").attachShadow({ mode: "open" }).innerHTML = `<b>${k}</b>`;
        document.querySelector("#old").textContent = p;
        return Promise.resolve().then(() => document.querySelector("#f").value);
      },
      [KEY, PLAIN],
    );
    assert.ok(!now.includes("xai-"));
    const all = `${await seen()}${await page.evaluate(() => document.querySelector("#host").shadowRoot.innerHTML)}`;
    assert.ok(!all.includes(KEY.slice(4, 16)));
    assert.ok(!all.includes(PLAIN));
    assert.equal(await handedOver(), KEY);
  });

  it("can be used inside a modal dialog, and after the page was loaded again", async () => {
    await fresh();
    await put(`<dialog><p id=k></p></dialog>`);
    await page.evaluate((k) => {
      document.querySelector("dialog").showModal();
      document.querySelector("#k").textContent = k;
    }, KEY);
    await page.waitForTimeout(250);
    assert.equal(await handedOver(), KEY);

    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    await page.evaluate((k) => (document.querySelector("#box").innerHTML = `<input readonly value="${k}">`), KEY);
    await page.evaluate(SHIELD);
    assert.ok(!(await seen()).includes(KEY.slice(4, 16)));
    assert.equal(await handedOver(), KEY);
  });

  const BASE64 = "qL8v" + "T2xPz9Rk4WmYc7Hd1NbJf6Gs3VtAe5Uo0IyXwZqKrMh" + "=";
  it("hides and hands over a base64 key that ends in =", async () => {
    for (const key of [BASE64, `${BASE64.slice(0, -2)}==`]) {
      await fresh();
      await put(`<code>${key}</code>`);
      assert.ok(!(await seen()).includes(key.slice(0, 12)));
      assert.equal(await handedOver(), key);
    }
  });

  it("finds a prefixed key inside a longer string, and never offers part of an unprefixed one", async () => {
    const r8 = "r8_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lM6q";
    for (const text of [`--token=${r8}`, `token:${r8}`, `replicate login --token=${r8}.`]) {
      await fresh();
      await page.evaluate((t) => (document.querySelector("#box").textContent = t), text);
      assert.equal(await handedOver(), r8, text);
    }
    for (const text of [`12|${PLAIN}`, `aB3$${PLAIN}`, `${PLAIN}%2F9`, `token:${PLAIN}`]) {
      await fresh();
      await page.evaluate((t) => (document.querySelector("#box").textContent = t), text);
      assert.ok(!(await seen()).includes(PLAIN), text);
      assert.ok(await button().isHidden(), text);
    }
  });

  it("lets a Copy button that uses a temporary field work", async () => {
    await fresh();
    await page.evaluate((k) => {
      const b = Object.assign(document.createElement("button"), { textContent: "Copy" });
      b.onclick = () => {
        const t = document.createElement("textarea");
        t.value = k;
        document.body.append(t);
        t.select();
        document.execCommand("copy");
        t.remove();
      };
      document.querySelector("#box").append(b);
    }, PLAIN);
    await page.getByRole("button", { name: "Copy", exact: true }).click();
    assert.equal(await clipboard(), PLAIN);
  });

  it("hides a key in a locked password field, and leaves a choice's value alone", async () => {
    await fresh();
    await put(`<input type=password readonly value="${KEY}"><select name=p><option value="${PLAIN}" selected>${PLAIN}</option></select>`);
    assert.ok(!(await seen()).replace(`value="${PLAIN}"`, "").includes(KEY.slice(4, 16)));
    assert.equal(await page.evaluate(() => document.querySelector("select").value), PLAIN);
    assert.equal(await handedOver(), KEY);
  });

  it("stays fast on a page with many IDs", async () => {
    await fresh();
    const ms = await page.evaluate(async () => {
      const id = () => `proj_${Array.from({ length: 24 }, () => "aB3dE6gH9jK2mN5pQ8sT"[Math.floor(Math.random() * 20)]).join("")}1aB`;
      const html = Array.from({ length: 2000 }, () => `<tr data-id="x"><td>${id()}</td></tr>`).join("");
      const t = performance.now();
      document.querySelector("#box").innerHTML = `<table>${html}</table>`;
      await new Promise((r) => setTimeout(r, 0));
      return performance.now() - t;
    });
    assert.ok(ms < 1500, `${ms} ms`);
  });
});
