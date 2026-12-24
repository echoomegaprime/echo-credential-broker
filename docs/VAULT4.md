# Vault 4.0 — as built

Vault 4.0 is a layer **inside** the existing broker, not a parallel
module. It adds three things the v2 broker lacked:

1. **ESH enforcement in the authorization path** — seat↔OAuth-client
   identity, owner-set envelopes, and signed, capped, entry-scoped ESH
   grants, evaluated on every credential *use* inside the gateway's
   single dispatch path (`src/lib/vault/v2/gateway.ts`).
2. **A service-consumption path** — enrolled workload clients (headless
   daemons) holding owner-set envelopes that can use credentials
   broker-side without per-request human taps, in-envelope only.
3. **An Echo SDK cap** for the consumption path
   (`echo.vault.consume`, `src/lib/vault/v4/sdk-cap.ts`).

The layer is **off by default**: unless `ECHO_VAULT_V4_ENABLED=1`, the
gateway behaves exactly as v2.

## Layout

| File | Role |
|---|---|
| `src/lib/vault/v4/vault4-policy.ts` | Pure rules: envelopes, ESH grants, owner assertions, audit allowlist, tier ladder (T0 50 / T1 25 / T2 10 / T3 5 / irreversible 3 per 24 h), truthful counts |
| `src/lib/vault/v4/vault4-store.ts` | Seat identities, envelopes, grants — memory + SQL (migration `0015`) |
| `src/lib/vault/v4/esh-verifier.ts` | Real OpenSSH SSHSIG (Ed25519) verification of ESH grant signatures |
| `src/lib/vault/v4/esh-gateway.ts` | Tool→action/tier mapping and the gateway gate |
| `src/lib/vault/v4/service-envelope.ts` | Workload service envelopes (migration `0016`) |
| `src/lib/vault/v4/node-delivery.ts` | Mode B delivery records (migration `0016`) |
| `src/lib/vault/v4/owner-assertions.ts` | Console step-up → v4 owner assertion bridge |
| `src/lib/vault/v4/defaults.ts` | Production assembly from env |
| `src/lib/vault/v4/sdk-cap.ts` | `echo.vault.consume` cap definition + registration record |

## How a call flows

`dispatchTool` (the one entry point for HTTP MCP, REST and stdio):

1. The planner maps the tool to a capability; the policy engine
   evaluates scopes/rules/tiers. **A policy deny is final** — the ESH
   layer never rescues it, and never spends a grant use on it.
2. If the caller presented `esh_grant_id` (a synthetic arg the gateway
   strips before planning, digests or ledgers), the grant is fully
   checked against the call — seat binding, envelope, action, tier,
   entry scope, expiry, use cap, revocation — and spent atomically.
   Any failure denies the call (`esh_denied`). Success substitutes for
   the Telegram approval **and** the per-entry consent flow.
3. A seat-bound client without a grant gets its envelope as a hard
   ceiling: no envelope → deny; outside the ceiling → deny; inside →
   the normal policy/approval path applies unchanged.
4. A workload client with a service envelope: an in-envelope call
   spends from the envelope's window budget and substitutes for the
   approval. An out-of-envelope or over-budget call is **denied at the
   envelope**, ledgered, and falls back to the normal approval path —
   it never executes without owner authority.
5. Unbound clients are completely unaffected.

Every gate outcome is appended to the existing hash-chained ledger as
`vault.esh.grant.use` / `vault.esh.service.use` rows with
secret-refusing parameter digests (the grant signature is never
digested, ledgered or returned).

## ESH grant signature contract ("ESH grant payload v1")

`grant.signature` is an armored OpenSSH `SSH SIGNATURE` (as produced by
`ssh-keygen -Y sign`) over the canonical JSON of exactly:
`{actions, entry_ids, expires_at, grant_id, issued_at, max_uses,
oauth_client_id, seat_id, session_id, tier}` — actions/entry_ids
sorted, `entry_ids` null when unscoped, times in epoch ms. The signing
namespace must match `ECHO_VAULT_ESH_NAMESPACE` (default
`echo-vault-esh-grant`) and the embedded public key must byte-match a
configured trusted signer. Spend/revocation state is deliberately not
signed; the broker is the source of truth for it. With no trusted
signers configured, grant registration and spend fail closed.

## Consumption modes

- **Mode A — broker-injected (built, the default).** The service calls
  `entry_use` / `credential_use` / `provider_request`; the broker
  attaches the credential to the provider request itself and returns
  only the provider's response. The service never receives the value.
  This is what the SDK cap routes to.
- **Mode B — node delivery (built).** For providers that require the
  service to present a key: the owner approves a delivery (entry + node +
  service + expiry) on the console's Key deliveries page
  (`/console/deliveries?node=workload:<name>&key=<entry id>~<service>` fills it in); the named node claims it once
  with `POST /api/node/deliveries/claim` and its workload token.
  `POST /api/node/deliveries` lists what is waiting, without values. Both
  answer only on the broker's own machine: the connection
  itself must be loopback, and a request that carries a proxy or tunnel
  header, or another host name, gets 404. Each claim writes a
  `vault.node.delivery.claim` ledger row first; without the row, no value
  leaves. Only `api_key` and `oauth_token` entries can be delivered.
  Neither route is a gateway tool, so no agent client can reach them.

## Owner administration

Admin tools (`admin_vault4_*`, tier-3 `vault.admin.*` capabilities)
are exposed on the gateway and in the owner console. Every admin call
requires a fresh (≤5 min) verified owner assertion; the console's
WebAuthn step-up is bridged into the v4 verifier by
`owner-assertions.ts`. The local stdio identity cannot administer
Vault 4 (no owner assertion exists for it) — owner enrollment is the
passkey console, by design.

## Deploy readiness

**What changes in production when this ships:** the broker gains the
v4 layer (off until the env flag is set), two additive migrations
(`0015`, `0016` — new tables only, nothing altered or dropped), nine
admin tools, one registration tool (`esh_grant_present`), and two
synthetic args on every tool schema. With the flag off, behaviour is
byte-for-byte v2.

**Deploy steps, in order:**

1. Merge this PR; deploy the broker as usual.
2. Run migrations `0015_vault_esh_identity.sql` and
   `0016_vault_service_consumption.sql` (additive; the migrator runs
   them in name order).
3. Set on the broker host: `ECHO_VAULT_V4_ENABLED=1`,
   `ECHO_VAULT_ESH_TRUSTED_SIGNERS_FILE` (one OpenSSH public key per
   line — the ESH signer key(s) Bob controls), and optionally
   `ECHO_VAULT_ESH_NAMESPACE`. Restart the broker.
4. **Bob — owner enrollment:** sign in to the owner console with the
   passkey (already the v2 flow). This is the only owner-auth surface;
   nothing else can administer Vault 4.
5. **Bob — create seats and envelopes:** in the console, create one
   seat identity per agent seat (bound to its OAuth client id) and set
   each seat's envelope (actions, max tier, entry scope).
6. **Bob — create service envelopes:** one per workload (the swarm
   fusion worker first): named entries, max uses per window.
7. **ESH signer alignment (deploy gate):** the ESH side must sign
   grants with the "ESH grant payload v1" contract above (namespace +
   canonical payload). Until it does, grants cannot register — the
   broker fails closed; envelopes and service envelopes work without
   ESH grants.
8. **SDK cap registration:** register `echo.vault.consume` in the SDK
   gate catalog with the record in `src/lib/vault/v4/sdk-cap.ts`
   (checked 2026-12-19: currently unregistered; the catalog lives
   outside this repo, so registration is this step, not part of the
   PR). Also register this build in `echoomegaprime/echo-universal`
   and record it in ECF per the Plugin & Artifact Law.
9. **Migration of existing entries:** none required. Vault 4 governs
   the same entry store v2 already uses; entries do not move. Per-seat
   and per-service *envelopes* (steps 5–6) are the only new records.

**Rollback:** unset `ECHO_VAULT_V4_ENABLED` and restart — the layer
disappears and v2 behaviour is restored exactly. The two migrations
are additive and can stay in place harmlessly; dropping the v4 tables
is optional and only safe after confirming no envelope/grant state is
still wanted.

**Decisions Bob must make, in order:** (1) the trusted ESH signer
key(s) for step 3; (2) per-seat envelopes (step 5); (3) per-service
envelopes (step 6); (4) whether the ESH signer adopts the payload-v1
contract now or grants stay dark while envelopes ship (step 7).

**Phase-2 review fix (2026-12-20):** the independent review found one
real authorization defect. On the grant path, the tool's required
minimum tier (the mapping in `esh-gateway.ts`) was never enforced
against the grant: `authorizeAndSpend` / `authorizeAgent` compared the
grant's tier only against the envelope ceiling, so a T0 grant
(cap 50) containing `entry.use` could authorize `entry_inject` (T3)
and skip the per-request Telegram approval that tool otherwise
requires. Fixed by threading the mapping's tier through
`applyEshGate` → `authorizeAndSpend` → `authorizeAgent` as a required
tier: a grant below it denies (`esh_denied`), spends nothing and
rescues nothing — the same semantics as every other gate deny, and an
unknown required tier fails closed. (The no-grant ceiling path already
enforced the tier via `checkEnvelopeCeiling` and is unchanged.) New
deny-path tests present below-tier grants to `entry_inject` (T3),
`entry_transfer` (T3) and an entry-use write (T2) end-to-end through
the real gateway, plus policy- and store-level checks and exact-tier
positive controls; the gateway deny test fails against the pre-fix
policy. Full vault suite after the fix: 997 tests, 988 pass, 1 fail
(the pre-existing injector list-ordering flake, also failing
intermittently on the unmodified branch), 8 skipped.
