import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  registeredSecretCount,
  registerSecretForRedaction,
  clearRegisteredSecrets,
} from "../redaction.ts";
import {
  beginEbayOAuth,
  clearEbayTokenCacheForTests,
  ebayEnabled,
  ebayRef,
  ebayRequest,
  EbayError,
  handleEbayCallback,
  MemoryEbayStateStore,
  type EbayDeps,
} from "./ebay.ts";

/** Fake store + fake fetch only — no live eBay, no real vault, no DB. */
const APP = "FakeAppId-1234567890";
const CERT = "fake-cert-value-1234567890";
const RUNAME = "Fake-RuName-1234";
const REFRESH = "fake-refresh-value-1234567890";
const ACCESS = "fake-access-value-1234567890";
const CODE = "fake-auth-code-1234567890";
const T0 = 1_800_000_000_000;

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function harness(options?: {
  env?: Record<string, string>;
  now?: () => number;
  omit?: string[];
  handler?: (call: Call, calls: Call[]) => Response | undefined;
}) {
  const values = new Map<string, string>([
    [ebayRef("sandbox", "app_id"), APP],
    [ebayRef("sandbox", "cert_id"), CERT],
    [ebayRef("sandbox", "dev_id"), "fake-dev-id-1234"],
    [ebayRef("sandbox", "runame"), RUNAME],
    [ebayRef("sandbox", "refresh_token"), REFRESH],
    [ebayRef("production", "app_id"), APP],
    [ebayRef("production", "cert_id"), CERT],
    [ebayRef("production", "runame"), RUNAME],
    [ebayRef("production", "refresh_token"), REFRESH],
  ]);
  for (const ref of options?.omit ?? []) values.delete(ref);
  const calls: Call[] = [];
  const puts: Array<{ account: string; secret: string }> = [];
  const stateStore = new MemoryEbayStateStore();
  const deps: EbayDeps = {
    env: {
      ECHO_VAULT_EBAY_ENABLED: "1",
      ECHO_VAULT_EBAY_SANDBOX_APP_ID: APP,
      ECHO_VAULT_EBAY_SANDBOX_RUNAME: RUNAME,
      ECHO_VAULT_EBAY_SANDBOX_EXPECTED_USER_ID: "seller-fixture",
      ECHO_VAULT_EBAY_PRODUCTION_APP_ID: APP,
      ECHO_VAULT_EBAY_PRODUCTION_RUNAME: RUNAME,
      ECHO_VAULT_EBAY_PRODUCTION_EXPECTED_USER_ID: "seller-fixture",
      ...(options?.env ?? {}),
    } as NodeJS.ProcessEnv,
    now: options?.now ?? (() => T0),
    stateStore,
    store: {
      resolveSecret: async (ref: string) => values.get(ref) ?? null,
      put: async (input) => {
        puts.push({ account: input.account, secret: input.secret });
        values.set(`vault://${input.provider}/${input.account}`, input.secret);
        return {
          ref: `vault://${input.provider}/${input.account}`,
          provider: input.provider,
          account: input.account,
          type: input.type,
          status: "imported" as const,
          last_verified: null,
          fingerprint: null,
          source: input.source,
        };
      },
    },
    fetch: (async (url: URL, init: RequestInit) => {
      const call: Call = {
        url: String(url),
        method: init.method ?? "GET",
        headers: { ...(init.headers as Record<string, string>) },
        body: typeof init.body === "string" ? init.body : undefined,
      };
      calls.push(call);
      const custom = options?.handler?.(call, calls);
      if (custom) return custom;
      if (call.url === "https://apiz.sandbox.ebay.com/commerce/identity/v1/user/")
        return json({ userId: "seller-fixture" });
      if (call.url.endsWith("/identity/v1/oauth2/token")) {
        return json({ access_token: ACCESS, expires_in: 7200, token_type: "User Access Token" });
      }
      return json({ ok: true });
    }) as unknown as typeof fetch,
  };
  return { deps, calls, puts, values, stateStore };
}

const tokenCalls = (calls: Call[]) =>
  calls.filter((c) => c.url.endsWith("/identity/v1/oauth2/token"));
const apiCalls = (calls: Call[]) =>
  calls.filter((c) => !c.url.endsWith("/identity/v1/oauth2/token"));
const codeOf = (code: string) => (e: unknown) => e instanceof EbayError && e.code === code;

describe("ebay core (fake store/fetch, no live eBay)", () => {
  beforeEach(() => clearEbayTokenCacheForTests());

  it('is disabled by default and only "1" enables it', async () => {
    assert.equal(ebayEnabled({} as NodeJS.ProcessEnv), false);
    assert.equal(ebayEnabled({ ECHO_VAULT_EBAY_ENABLED: "true" } as NodeJS.ProcessEnv), false);
    assert.equal(ebayEnabled({ ECHO_VAULT_EBAY_ENABLED: "1" } as NodeJS.ProcessEnv), true);
    const { deps, calls } = harness();
    deps.env = {} as NodeJS.ProcessEnv;
    await assert.rejects(
      ebayRequest(
        { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer" },
        deps,
      ),
      codeOf("ebay_disabled"),
    );
    await assert.rejects(
      beginEbayOAuth({ environment: "sandbox", client_id: "oc_test" }, deps),
      codeOf("ebay_disabled"),
    );
    assert.equal(
      (
        await handleEbayCallback(
          new Request("https://broker.example/api/ebay/oauth/callback?code=x&state=y"),
          deps,
        )
      ).status,
      404,
    );
    assert.equal(calls.length, 0, "disabled module never calls upstream");
  });

  it("production needs its own kill switch, sandbox does not", async () => {
    const { deps, calls } = harness();
    await assert.rejects(
      ebayRequest(
        { environment: "production", method: "GET", path: "/sell/inventory/v1/offer" },
        deps,
      ),
      codeOf("ebay_production_disabled"),
    );
    await assert.rejects(
      beginEbayOAuth({ environment: "production", client_id: "oc_test" }, deps),
      codeOf("ebay_production_disabled"),
    );
    assert.equal(calls.length, 0);
    const open = harness({ env: { ECHO_VAULT_EBAY_PRODUCTION_ENABLED: "1" } });
    const res = await ebayRequest(
      { environment: "production", method: "GET", path: "/sell/inventory/v1/offer" },
      open.deps,
    );
    assert.equal(res.status, 200);
    assert.ok(apiCalls(open.calls)[0].url.startsWith("https://api.ebay.com/"));
  });

  it("denies anything off the allowlist before any token or API call", async () => {
    const { deps, calls } = harness();
    for (const [method, path] of [
      ["POST", "/identity/v1/oauth2/token"],
      ["GET", "https://evil.example/sell/inventory/v1/offer"],
      ["DELETE", "/sell/inventory/v1/inventory_item/SKU-1"],
      ["GET", "/sell/finances/v1/transaction"],
      ["POST", "/sell/fulfillment/v1/order"],
    ] as const) {
      await assert.rejects(
        ebayRequest({ environment: "sandbox", method, path }, deps),
        codeOf("ebay_route_not_allowed"),
        `${method} ${path}`,
      );
    }
    assert.equal(calls.length, 0);
  });

  it("injects auth + marketplace headers server-side and redacts secrets from the body", async () => {
    const { deps, calls } = harness({
      handler: (call) =>
        call.url.endsWith("/identity/v1/oauth2/token")
          ? undefined
          : json({
              offerId: "123",
              access_token: ACCESS,
              echo: `cert=${CERT} tok=${ACCESS} ref=${REFRESH}`,
            }),
    });
    const res = await ebayRequest(
      { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer?limit=1" },
      deps,
    );
    const [token] = tokenCalls(calls);
    assert.equal(token.url, "https://api.sandbox.ebay.com/identity/v1/oauth2/token");
    assert.equal(
      token.headers.Authorization,
      `Basic ${Buffer.from(`${APP}:${CERT}`).toString("base64")}`,
    );
    const form = new URLSearchParams(token.body);
    assert.equal(form.get("grant_type"), "refresh_token");
    assert.ok(form.get("scope")?.includes("sell.inventory"));
    const [api] = apiCalls(calls);
    assert.equal(api.headers.Authorization, `Bearer ${ACCESS}`);
    assert.equal(api.headers["Content-Language"], "en-US");
    assert.equal(api.headers["X-EBAY-C-MARKETPLACE-ID"], "EBAY_US");
    const shown = JSON.stringify(res);
    for (const secret of [CERT, REFRESH, ACCESS])
      assert.ok(!shown.includes(secret), "secret leaked in result");
    assert.equal((res.json as { offerId: string }).offerId, "123");
  });

  it("caches the access token, re-mints inside the skew margin", async () => {
    let now = T0;
    const { deps, calls } = harness({ now: () => now });
    const get = () =>
      ebayRequest(
        { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer" },
        deps,
      );
    await get();
    await get();
    assert.equal(tokenCalls(calls).length, 1, "second call reuses the cached token");
    now = T0 + 7200_000 - 60_000; // 1 min before expiry: inside the 2-min margin
    await get();
    assert.equal(tokenCalls(calls).length, 2);
  });

  it("uses a client-credentials app token for Browse, no seller consent needed", async () => {
    const { deps, calls } = harness({ omit: [ebayRef("sandbox", "refresh_token")] });
    const res = await ebayRequest(
      { environment: "sandbox", method: "GET", path: "/buy/browse/v1/item_summary/search?q=comic" },
      deps,
    );
    assert.equal(res.status, 200);
    assert.equal(
      new URLSearchParams(tokenCalls(calls)[0].body).get("grant_type"),
      "client_credentials",
    );
  });

  it("retries a 401 once for GET, never replays a write", async () => {
    let apiSeen = 0;
    const get = harness({
      handler: (call) => {
        if (call.url.endsWith("/identity/v1/oauth2/token")) return undefined;
        apiSeen += 1;
        return apiSeen === 1 ? json({ errors: [] }, 401) : json({ ok: true });
      },
    });
    assert.equal(
      (
        await ebayRequest(
          { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer" },
          get.deps,
        )
      ).status,
      200,
    );
    assert.equal(apiCalls(get.calls).length, 2);
    assert.equal(tokenCalls(get.calls).length, 2, "401 forced a re-mint");

    clearEbayTokenCacheForTests();
    const post = harness({
      handler: (call) =>
        call.url.endsWith("/identity/v1/oauth2/token") ? undefined : json({ errors: [] }, 401),
    });
    for (const [path, reason] of [
      ["/sell/inventory/v1/offer/123/publish", "ebay_route_not_allowed"],
      ["/sell/inventory/v1/offer", "ebay_writes_disabled"],
    ]) {
      await assert.rejects(
        ebayRequest({ environment: "sandbox", method: "POST", path }, post.deps),
        codeOf(reason),
      );
    }
    assert.equal(post.calls.length, 0);
  });

  it("denies redirects", async () => {
    const { deps } = harness({
      handler: (call) =>
        call.url.endsWith("/identity/v1/oauth2/token")
          ? undefined
          : new Response(null, { status: 302, headers: { location: "https://evil.example/" } }),
    });
    await assert.rejects(
      ebayRequest(
        { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer" },
        deps,
      ),
      codeOf("ebay_redirect_denied"),
    );
  });

  it("begin builds the consent URL and stores only a hashed, expiring state", async () => {
    const { deps, stateStore } = harness();
    const begun = await beginEbayOAuth(
      { environment: "sandbox", client_id: "oc_test_client" },
      deps,
    );
    const url = new URL(begun.authorize_url);
    assert.equal(url.origin + url.pathname, "https://auth.sandbox.ebay.com/oauth2/authorize");
    assert.equal(url.searchParams.get("client_id"), APP);
    assert.equal(url.searchParams.get("redirect_uri"), RUNAME);
    assert.equal(url.searchParams.get("response_type"), "code");
    assert.ok(url.searchParams.get("scope")?.includes("commerce.identity.readonly"));
    assert.ok(!url.searchParams.get("scope")?.includes("sell.fulfillment"));
    assert.equal(begun.expires_at, new Date(T0 + 600_000).toISOString());
    const [row] = [...stateStore.records.values()];
    assert.match(row.state_hash, /^[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(row).includes(url.searchParams.get("state")!), "raw state stored");
    assert.equal(row.client_id, "oc_test_client");
    assert.ok(!begun.authorize_url.includes(CERT));
  });

  it("callback exchanges server-side, stores the refresh token, echoes nothing; replay burns", async () => {
    const NEW_REFRESH = "fake-new-refresh-1234567890";
    const { deps, calls, puts } = harness({
      handler: (call) =>
        call.url.endsWith("/identity/v1/oauth2/token")
          ? json({ access_token: ACCESS, refresh_token: NEW_REFRESH, expires_in: 7200 })
          : undefined,
    });
    const begun = await beginEbayOAuth({ environment: "sandbox", client_id: "oc_test" }, deps);
    const state = new URL(begun.authorize_url).searchParams.get("state")!;
    const callback = () =>
      handleEbayCallback(
        new Request(`https://broker.example/api/ebay/oauth/callback?code=${CODE}&state=${state}`),
        deps,
      );

    const res = await callback();
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    const page = await res.text();
    for (const secret of [CODE, ACCESS, NEW_REFRESH, CERT, state]) {
      assert.ok(!page.includes(secret), "callback page leaked material");
    }
    assert.deepEqual(puts, [{ account: "sandbox_refresh_token", secret: NEW_REFRESH }]);
    const form = new URLSearchParams(tokenCalls(calls)[0].body);
    assert.equal(form.get("grant_type"), "authorization_code");
    assert.equal(form.get("redirect_uri"), RUNAME);

    const replay = await callback();
    assert.equal(replay.status, 400, "state is single-use");
    assert.equal(tokenCalls(calls).length, 1, "replay never reaches the token endpoint");
    assert.equal(puts.length, 1);
  });

  it("expired, unknown and declined states all fail closed without an exchange", async () => {
    let now = T0;
    const { deps, calls, puts } = harness({ now: () => now });
    const begun = await beginEbayOAuth({ environment: "sandbox", client_id: "oc_test" }, deps);
    const state = new URL(begun.authorize_url).searchParams.get("state")!;
    now = T0 + 600_001; // past the 10-minute expiry
    const expired = await handleEbayCallback(
      new Request(`https://broker.example/api/ebay/oauth/callback?code=${CODE}&state=${state}`),
      deps,
    );
    assert.equal(expired.status, 400);
    const unknown = await handleEbayCallback(
      new Request(`https://broker.example/api/ebay/oauth/callback?code=${CODE}&state=nope`),
      deps,
    );
    assert.equal(unknown.status, 400);

    now = T0;
    const again = await beginEbayOAuth({ environment: "sandbox", client_id: "oc_test" }, deps);
    const state2 = new URL(again.authorize_url).searchParams.get("state")!;
    const declined = await handleEbayCallback(
      new Request(
        `https://broker.example/api/ebay/oauth/callback?error=access_denied&state=${state2}`,
      ),
      deps,
    );
    assert.equal(declined.status, 400);
    // The declined state is burned too: a later code on it does nothing.
    const after = await handleEbayCallback(
      new Request(`https://broker.example/api/ebay/oauth/callback?code=${CODE}&state=${state2}`),
      deps,
    );
    assert.equal(after.status, 400);
    assert.equal(calls.length, 0);
    assert.equal(puts.length, 0);
  });

  it("requires the operator's expected user and rejects another seller without storing anything", async () => {
    const input = { environment: "sandbox", client_id: "unit" } as const;
    const missing = harness({ env: { ECHO_VAULT_EBAY_SANDBOX_EXPECTED_USER_ID: "" } });
    await assert.rejects(
      beginEbayOAuth(input, missing.deps),
      codeOf("ebay_configuration_unavailable"),
    );
    const { deps, puts, calls } = harness({
      handler: (c) =>
        c.url.endsWith("/token")
          ? json({ refresh_token: "mock-refresh-other", access_token: ACCESS })
          : json({ userId: "someone-else" }),
    });
    const state = new URL((await beginEbayOAuth(input, deps)).authorize_url).searchParams.get(
      "state",
    );
    const r = await handleEbayCallback(
      new Request("https://example.invalid/cb?state=" + state + "&code=" + CODE),
      deps,
    );
    assert.equal(r.status, 400);
    assert.equal(puts.length, 0);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, "https://apiz.sandbox.ebay.com/commerce/identity/v1/user/");
  });

  it("invalidates consent and cached access after rotation", async () => {
    const { deps, values, calls, puts } = harness();
    const get = () =>
      ebayRequest(
        { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer" },
        deps,
      );
    await get();
    const ref = ebayRef("sandbox", "refresh_token");
    const begun = await beginEbayOAuth({ environment: "sandbox", client_id: "test" }, deps);
    values.set(ref, "mock-rotated-refresh");
    const state = new URL(begun.authorize_url).searchParams.get("state");
    const r = await handleEbayCallback(
      new Request("https://example.invalid/cb?state=" + state + "&code=" + CODE),
      deps,
    );
    assert.equal(r.status, 400);
    assert.equal(puts.length, 0);
    assert.equal(tokenCalls(calls).length, 1);
    await get();
    assert.equal(tokenCalls(calls).length, 2);
  });

  it("bounds callback inputs and rate without registering caller text", async () => {
    const { deps, calls } = harness();
    const before = registeredSecretCount();
    const invoke = (query: string) =>
      handleEbayCallback(new Request("https://example.invalid/cb?" + query), deps);
    const url = "state=" + "a".repeat(43) + "&code=";
    assert.equal((await invoke(url + "x".repeat(8192))).status, 400);
    for (let i = 0; i < 60; i++)
      assert.equal((await invoke(url + "untrusted-code-" + i)).status, 400);
    assert.equal((await invoke(url + "limited")).status, 429);
    assert.equal(registeredSecretCount(), before);
    assert.equal(calls.length, 0);
  });

  it("burns ambiguous or oversized input without exchanging anything", async () => {
    const { deps, calls } = harness();
    for (const code of ["x".repeat(4097), "first&code=second"]) {
      const first = await beginEbayOAuth({ environment: "sandbox", client_id: "unit" }, deps);
      const state = new URL(first.authorize_url).searchParams.get("state");
      const r = await handleEbayCallback(
        new Request("https://example.invalid/cb?state=" + state + "&code=" + code),
        deps,
      );
      assert.equal(r.status, 400);
    }
    assert.equal(calls.length, 0);
  });

  it("fails closed at the registration budget without evicting existing values", async () => {
    const { deps, calls } = harness();
    try {
      for (let i = 0; registeredSecretCount() < 2048; i++)
        registerSecretForRedaction("test-sentinel-" + i);
      await assert.rejects(
        beginEbayOAuth({ environment: "sandbox", client_id: "unit" }, deps),
        codeOf("ebay_redaction_unavailable"),
      );
      assert.equal(registeredSecretCount(), 2048);
      assert.equal(calls.length, 0);
    } finally {
      clearRegisteredSecrets();
    }
  });

  it("missing stored fields fail by ref name only", async () => {
    const { deps, calls } = harness({ omit: [ebayRef("sandbox", "refresh_token")] });
    await assert.rejects(
      ebayRequest(
        { environment: "sandbox", method: "GET", path: "/sell/inventory/v1/offer" },
        deps,
      ),
      (e: unknown) =>
        e instanceof EbayError &&
        e.code === "ebay_credential_unavailable" &&
        e.message.includes("vault://ebay/sandbox_refresh_token"),
    );
    assert.equal(calls.length, 0);
  });
});
