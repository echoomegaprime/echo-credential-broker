/**
 * Echo SDK capability for the Vault 4.0 service-consumption path
 * (Plugin Law: every capability ships its SDK cap in the same build).
 *
 * The cap is the gate-facing face of the consumption path: a service on
 * a fleet node invokes `echo.vault.consume` through the SDK gate; the
 * gate routes it to the broker's REST tool endpoint with the service's
 * workload identity; the broker evaluates the caller's service envelope
 * (or, for seat clients, its ESH grant) and performs the credential use
 * broker-side. The cap never carries a credential value in either
 * direction.
 *
 * Registration state (checked 2026-12-19 against the live SDK catalog):
 * `echo.vault.consume` is UNREGISTERED in the gate catalog. The catalog
 * is the registry of record and lives outside this repo, so this file
 * is the cap definition + registration record for the PR; the catalog
 * registration itself is a deploy step (see docs/VAULT4.md) performed
 * through the gate's registration route with this exact record.
 */
export const VAULT_CONSUME_CAP = Object.freeze({
  id: "echo.vault.consume",
  capability_id: "echo.vault.consume",
  description:
    "Use a Vault 4.0 credential broker-side for an enrolled service: the broker evaluates the caller's owner-set service envelope (named entries, capped uses per window) or ESH grant, injects the credential into the provider request itself, and returns only the provider's response. The calling service never receives the credential value; out-of-envelope calls fail closed. Mode B (node delivery into a service's memory via systemd LoadCredential) is owner-approved per delivery and is not exposed on this cap.",
  handler_kind: "router",
  target_node: "forge",
  /** The broker scope the gate's workload identity must hold. */
  required_scope: "vault.write",
  /** Broker-injected use under an owner envelope; no value crosses. */
  danger_tier: 2,
  rate_cost: 1.0,
  is_builtin: false,
  /** Broker surface the cap routes to (REST tool shim, workload token auth). */
  broker: Object.freeze({
    transport: "POST /api/rest/tool",
    identity: "workload token (ECHO_VAULT_WORKLOAD_TOKENS_FILE)",
    tools: Object.freeze(["entry_use", "credential_use", "provider_request", "entry_list", "vault_status"]),
    authorization: "Vault 4.0 service envelope (this build) or ESH grant for seat clients",
  }),
});
