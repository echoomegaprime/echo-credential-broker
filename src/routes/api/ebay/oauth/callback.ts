// library-first: echo.functions.search → no existing impl found (2026-11-14)
import { createFileRoute } from "@tanstack/react-router";

/**
 * eBay seller-OAuth accept URL (the RuName's registered callback,
 * EBAY_CALLBACK_PATH in lib/vault/v2/ebay.ts). GET only — that is how eBay
 * redirects the owner's browser back. All logic lives in handleEbayCallback:
 * the disabled-by-default gate, single-use expiring `state` bound to the
 * environment and client, the server-side code exchange, and storing the
 * refresh token in the vault. No code, token or credential ever appears in
 * the response, and this route authenticates nothing by itself — an unknown
 * or replayed state fails closed in the core.
 */
export const Route = createFileRoute("/api/ebay/oauth/callback")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        (await import("@/lib/vault/v2/bootstrap.ts")).ensureV2Configured();
        const { handleEbayCallback } = await import("@/lib/vault/v2/ebay.ts");
        return handleEbayCallback(request);
      },
    },
  },
});
