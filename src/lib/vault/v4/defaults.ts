/**
 * Production assembly for the Vault 4 gateway layer.
 *
 * The layer is OFF unless explicitly enabled — an existing deployment
 * behaves exactly as v2 until the owner turns Vault 4 on:
 *
 *   ECHO_VAULT_V4_ENABLED=1                     master switch
 *   ECHO_VAULT_ESH_TRUSTED_SIGNERS_FILE=<path>  file with one OpenSSH
 *     public key per line (the ESH human principal's signer keys), or
 *   ECHO_VAULT_ESH_TRUSTED_SIGNERS=<keys>       the same, inline
 *   ECHO_VAULT_ESH_NAMESPACE=<ns>               SSHSIG namespace
 *     (default "echo-vault-esh-grant")
 *
 * With the layer on but no trusted signers configured, the ESH verifier
 * is absent and the store denies every grant registration and spend —
 * owner admin (WebAuthn-verified) still works, grants fail closed.
 * No key material is ever logged; an unreadable signers file is treated
 * as "no signers", never as a reason to trust anything.
 */
import { readFileSync } from "node:fs";
import { createEshGrantVerifier, ESH_GRANT_NAMESPACE_DEFAULT } from "./esh-verifier.ts";
import type { Vault4GatewayDeps } from "./esh-gateway.ts";
import { verifyRecordedOwnerAssertion } from "./owner-assertions.ts";
import { SqlVault4Store } from "./vault4-store.ts";
import { SqlServiceEnvelopeStore } from "./service-envelope.ts";
import { SqlNodeDeliveryStore } from "./node-delivery.ts";
import { log } from "../log.ts";

let cached: Vault4GatewayDeps | null | undefined;

function trustedSignerKeys(env: NodeJS.ProcessEnv): string[] {
  const inline = env.ECHO_VAULT_ESH_TRUSTED_SIGNERS?.trim();
  if (inline) return inline.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  const path = env.ECHO_VAULT_ESH_TRUSTED_SIGNERS_FILE?.trim();
  if (!path) return [];
  try {
    return readFileSync(path, "utf8")
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
  } catch {
    log.warn("vault4_signers_file_unreadable", {});
    return [];
  }
}

function buildDeps(env: NodeJS.ProcessEnv): Vault4GatewayDeps {
  const keys = trustedSignerKeys(env);
  const verifyEshGrant =
    keys.length > 0
      ? createEshGrantVerifier({
          trustedSignerKeys: keys,
          namespace: env.ECHO_VAULT_ESH_NAMESPACE?.trim() || ESH_GRANT_NAMESPACE_DEFAULT,
        })
      : undefined;
  return {
    store: new SqlVault4Store({ verifyOwner: verifyRecordedOwnerAssertion, verifyEshGrant }),
    services: new SqlServiceEnvelopeStore({ verifyOwner: verifyRecordedOwnerAssertion }),
    deliveries: new SqlNodeDeliveryStore({ verifyOwner: verifyRecordedOwnerAssertion }),
    // Transports have no console session; v4 admin assertions are only
    // ever supplied by the owner console (owner-console.ts merges its
    // own ownerAssertionFor over these defaults).
    ownerAssertionFor: () => null,
  };
}

/** The process-wide Vault 4 deps, or undefined when the layer is off. */
export function defaultVault4Deps(env: NodeJS.ProcessEnv = process.env): Vault4GatewayDeps | undefined {
  if (cached !== undefined && env === process.env) return cached ?? undefined;
  let deps: Vault4GatewayDeps | undefined;
  if (env.ECHO_VAULT_V4_ENABLED?.trim() === "1") {
    deps = buildDeps(env);
    log.info("vault4_layer_enabled", {
      esh_verifier: trustedSignerKeys(env).length > 0 ? "configured" : "absent_fail_closed",
    });
  }
  if (env === process.env) cached = deps ?? null;
  return deps;
}

let adminCached: Vault4GatewayDeps | null = null;

/**
 * The owner-admin assembly: NOT gated on the enable flag. Enrollment
 * precedes enablement — the owner must be able to create seats and
 * envelopes through the console before the enforcement layer is
 * switched on — so the console falls back to this set when the layer
 * is off. Same stores, same verifiers; only the gateway's enforcement
 * gate is flag-controlled.
 */
export function adminVault4Deps(env: NodeJS.ProcessEnv = process.env): Vault4GatewayDeps {
  if (adminCached && env === process.env) return adminCached;
  const deps = buildDeps(env);
  if (env === process.env) adminCached = deps;
  return deps;
}

/** Test hook: drop the cached assemblies. */
export function resetDefaultVault4DepsForTests(): void {
  cached = undefined;
  adminCached = null;
}
