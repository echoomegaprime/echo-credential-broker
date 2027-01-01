/**
 * Vault 4.0 gateway wiring: the tool → ESH action/tier mapping and the
 * authorization gate dispatchTool runs on every call (gateway.ts).
 *
 * The mapping (capability → v4 agent action + minimum ESH tier):
 *
 *   vault.status                                   counts.read     T0
 *   vault.list / vault.find / vault.metadata /
 *   vault.entry.list / vault.card.status           metadata.read   T0
 *   audit.read / audit.verify                      audit.read      T0
 *   vault.card.request / vault.card.open           card.request    T1
 *   vault.entry.use.read                           entry.use       T1
 *   <provider>.api.read  (generic proxy GET/HEAD)  entry.use       T1
 *   vault.entry.use.write                          entry.use       T2
 *   <provider>.api.write (generic proxy non-GET)   entry.use       T2
 *   vault.entry.transfer                           entry.use       T3 (both entries scope-checked)
 *   vault.entry.inject                             entry.use       T3
 *   vault.entry.create_key                         entry.use       T3 (ceiling only: never spends a grant)
 *
 * Provider-native tools (github_*, cloudflare_zone_get, …) are NOT v4
 * agent actions and stay governed by OAuth scopes + the policy engine
 * alone; the v4 envelope governs the vault-action surface, which is the
 * surface the Dec-14 design specifies.
 *
 * Gate semantics (all fail closed; every outcome is ledgered by the
 * gateway on the hash chain under vault.esh.* capabilities):
 *   - A caller presenting esh_grant_id is ALWAYS fully checked: seat
 *     binding by authenticated client id, envelope, grant policy and
 *     signature (store.authorizeAndSpend). Any failure denies the call.
 *     A successful spend substitutes for the per-request Telegram
 *     approval (and for the entry_use consent flow): the owner's
 *     envelope plus Bob's signed grant ARE the approval.
 *   - A seat-bound client (owner created the binding) with no grant:
 *     the envelope is a ceiling — no envelope, or an action/tier/entry
 *     outside it, denies outright. Inside the ceiling the normal policy
 *     path (scopes, Telegram approvals) still applies.
 *   - A workload client with a service envelope: an in-envelope spend
 *     substitutes for Telegram approval (a daemon cannot answer one);
 *     an out-of-envelope call falls back to the normal policy path, so
 *     it can never execute without owner authority either way.
 *   - Clients with no seat binding and no service envelope are
 *     unaffected: the v2 behaviour is unchanged until the owner enrolls.
 */
import type { ClientIdentity, LedgerEntryInput } from "../v2/contracts.ts";
import {
  Denied,
  ENROLLMENT_ACTION,
  checkEnvelopeCeiling,
  type OwnerAssertion,
} from "./vault4-policy.ts";
import type { Vault4Store } from "./vault4-store.ts";
import {
  checkServiceCeiling,
  type ServiceEnvelopeStore,
} from "./service-envelope.ts";
import type { NodeDeliveryStore } from "./node-delivery.ts";

export interface Vault4GatewayDeps {
  store: Vault4Store;
  services: ServiceEnvelopeStore;
  deliveries: NodeDeliveryStore;
  /**
   * A fresh, verified owner assertion for an admin identity, or null.
   * Production wires this to the owner console's WebAuthn step-up record
   * (owner-assertions.ts); the local stdio identity has no WebAuthn
   * assertion, so v4 admin refuses it — the console is the admin path.
   */
  ownerAssertionFor?: (identity: ClientIdentity) => OwnerAssertion | null;
}

export interface EshMapping {
  action: string;
  tier: string;
  entryId: string | null;
  extraEntryIds: string[];
  /**
   * The owner's envelope still limits this tool, but no grant and no service
   * envelope may stand in for the owner's own approval of the call.
   */
  ceilingOnly?: true;
}

const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

export function eshMappingFor(capability: string, params: Record<string, unknown>): EshMapping | null {
  const none: string[] = [];
  switch (capability) {
    case "vault.status":
      return { action: "counts.read", tier: "T0", entryId: null, extraEntryIds: none };
    case "vault.list":
    case "vault.find":
    case "vault.metadata":
    case "vault.entry.list":
    case "vault.card.status":
      return { action: "metadata.read", tier: "T0", entryId: null, extraEntryIds: none };
    case "audit.read":
    case "audit.verify":
      return { action: "audit.read", tier: "T0", entryId: null, extraEntryIds: none };
    case "vault.card.request":
    case "vault.card.open":
      return { action: "card.request", tier: "T1", entryId: null, extraEntryIds: none };
    case "vault.esh.enrollment.set":
    case "vault.esh.enrollment.revoke":
      // Agent-delegated service-envelope enrollment. The gate's grant
      // branch can spend a presented service.enrollment grant for these;
      // the tool handlers themselves refuse to run unless the gate
      // approved via a grant spend (a ceiling pass is never enough).
      return { action: ENROLLMENT_ACTION, tier: "T2", entryId: null, extraEntryIds: none };
    case "vault.entry.use.read":
      return { action: "entry.use", tier: "T1", entryId: str(params.entry_id), extraEntryIds: none };
    case "vault.entry.use.write":
      return { action: "entry.use", tier: "T2", entryId: str(params.entry_id), extraEntryIds: none };
    case "vault.entry.transfer": {
      const to = str(params.to_entry_id);
      return {
        action: "entry.use",
        tier: "T3",
        entryId: str(params.from_entry_id),
        extraEntryIds: to ? [to] : none,
      };
    }
    case "vault.entry.create_key":
      return { action: "entry.use", tier: "T3", entryId: str(params.entry_id), extraEntryIds: none, ceilingOnly: true };
    case "vault.entry.inject":
      return { action: "entry.use", tier: "T3", entryId: str(params.entry_id), extraEntryIds: none };
    default:
      break;
  }
  if (/^(github|cloudflare|openai|stripe|xai)\.api\.read$/.test(capability)) {
    return { action: "entry.use", tier: "T1", entryId: null, extraEntryIds: none };
  }
  if (/^(github|cloudflare|openai|stripe|xai)\.api\.write$/.test(capability)) {
    return { action: "entry.use", tier: "T2", entryId: null, extraEntryIds: none };
  }
  return null;
}

export type EshGateOutcome =
  | { kind: "approved" }
  | { kind: "pass" }
  | { kind: "deny"; error: string; detail: string };

interface GateArgs {
  v4: Vault4GatewayDeps;
  identity: ClientIdentity;
  capability: string;
  resource: string;
  task?: string;
  tier: number;
  mapping: EshMapping | null;
  grantId?: string;
  sessionId?: string;
  nowMs: number;
  record: (row: LedgerEntryInput) => Promise<boolean>;
}

const deny = (detail: string): EshGateOutcome => ({ kind: "deny", error: "esh_denied", detail });

/**
 * Run the Vault 4 gate for one planned call. Ledger rows for grant
 * issue/use/deny land under `vault.esh.grant.use` / `vault.esh.service.use`
 * on the gateway's hash chain; the tool's own row is written by the caller.
 */
export async function applyEshGate(args: GateArgs): Promise<EshGateOutcome> {
  const { v4, identity, mapping } = args;
  const eshRow = async (
    capability: string,
    decision: "allow" | "deny",
    result: "ok" | "denied",
    error?: string,
  ): Promise<void> => {
    await args.record({
      client_id: identity.client_id,
      capability,
      resource: args.resource,
      decision,
      tier: args.tier as 0 | 1 | 2 | 3,
      result,
      error,
      task: args.task,
    });
  };

  // 1. A presented grant is always fully checked, whatever the tool.
  if (args.grantId) {
    if (!mapping || mapping.ceilingOnly) return deny("an ESH grant was presented for a tool it cannot authorize");
    if (!args.sessionId) return deny("esh_session_id is required with esh_grant_id");
    try {
      const spend = await v4.store.authorizeAndSpend({
        oauthClientId: identity.client_id,
        grantId: args.grantId,
        action: mapping.action,
        requiredTier: mapping.tier,
        sessionId: args.sessionId,
        nowMs: args.nowMs,
        entryId: mapping.entryId,
        extraEntryIds: mapping.extraEntryIds,
      });
      await eshRow("vault.esh.grant.use", "allow", "ok");
      void spend;
      return { kind: "approved" };
    } catch (err) {
      const detail = err instanceof Denied ? err.message : "ESH authorization failed";
      await eshRow("vault.esh.grant.use", "deny", "denied", `esh_denied: ${detail}`);
      return deny(detail);
    }
  }

  // 2. Seat-bound client, no grant: the owner envelope is a ceiling.
  const seat = await v4.store.getSeatByClient(identity.client_id).catch(() => null);
  if (seat) {
    if (!mapping) return { kind: "pass" };
    const envelope = await v4.store.getEnvelope(seat.seatId).catch(() => null);
    if (!envelope) {
      await eshRow("vault.esh.grant.use", "deny", "denied", "esh_denied: no owner envelope for this seat");
      return deny("no owner envelope for this seat");
    }
    try {
      checkEnvelopeCeiling({
        envelope,
        action: mapping.action,
        tier: mapping.tier,
        entryId: mapping.entryId,
        extraEntryIds: mapping.extraEntryIds,
      });
    } catch (err) {
      const detail = err instanceof Denied ? err.message : "outside owner envelope";
      await eshRow("vault.esh.grant.use", "deny", "denied", `esh_denied: ${detail}`);
      return deny(detail);
    }
    return { kind: "pass" };
  }

  // 3. Workload client with a service envelope: spend substitutes for the
  //    per-request approval; out-of-envelope falls back to the policy path.
  if (identity.kind === "workload" && mapping && !mapping.ceilingOnly) {
    const envelope = await v4.services.getEnvelope(identity.client_id).catch(() => null);
    if (envelope) {
      try {
        checkServiceCeiling(envelope, mapping.action, mapping.entryId);
        for (const extra of mapping.extraEntryIds) checkServiceCeiling(envelope, mapping.action, extra);
        const spend = await v4.services.authorizeServiceUse({
          clientId: identity.client_id,
          action: mapping.action,
          nowMs: args.nowMs,
          entryId: mapping.entryId,
        });
        void spend;
        await eshRow("vault.esh.service.use", "allow", "ok");
        return { kind: "approved" };
      } catch (err) {
        const detail = err instanceof Denied ? err.message : "outside service envelope";
        await eshRow("vault.esh.service.use", "deny", "denied", `esh_denied: ${detail}`);
        return { kind: "pass" };
      }
    }
  }

  return { kind: "pass" };
}
