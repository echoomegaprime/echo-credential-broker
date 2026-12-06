import { createFileRoute } from "@tanstack/react-router";

/**
 * In-chat entry card: the widget in the owner's chat posts the typed secret
 * here, straight to the vault (never through the MCP host or the model).
 * Capability + verifier in the body are the credential — see
 * src/lib/vault/v2/chat-card-http.ts and docs/IN-CHAT-CARD.md.
 */
const handle = async (request: Request): Promise<Response> => {
  (await import("@/lib/vault/v2/bootstrap.ts")).ensureV2Configured();
  const { handleChatCardRedeem } = await import("@/lib/vault/v2/chat-card-http.ts");
  return handleChatCardRedeem(request);
};

export const Route = createFileRoute("/api/card/redeem")({
  server: {
    handlers: {
      OPTIONS: async ({ request }) => handle(request),
      POST: async ({ request }) => handle(request),
    },
  },
});
