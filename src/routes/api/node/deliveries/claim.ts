import { createFileRoute } from "@tanstack/react-router";

/**
 * Vault 4.0 node deliveries, same machine and workload token only.
 * See src/lib/vault/v4/node-delivery-http.ts.
 */
export const Route = createFileRoute("/api/node/deliveries/claim")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const { handleNodeDeliveryClaim } = await import("@/lib/vault/v4/node-delivery-http.ts");
        return handleNodeDeliveryClaim(request);
      },
    },
  },
});
