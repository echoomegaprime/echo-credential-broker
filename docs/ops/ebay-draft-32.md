# eBay broker draft 32

**Disabled. No publication or seller writes.** This branch is for independent review. Neither eBay client scope is grantable. The global enable flag defaults off. Production also requires its separate switch. Neither switch authorizes mutations.

## Read and consent boundaries

- Reads use an exact route and query allowlist. The order, bulk inventory and publication routes are absent. The generic broker refuses eBay before import or credential lookup.
- The operator must supply the public application ID, public redirect name and expected immutable seller ID separately for each environment. The server configuration keys follow `ECHO_VAULT_EBAY_<SANDBOX|PRODUCTION>_<APP_ID|RUNAME|EXPECTED_USER_ID>`. These public configuration fields replace the previous App ID and RuName lookups in the secret store. The authorization URL goes through normal output redaction. If redaction changes it, issuance fails.
- Cert ID and refresh values remain in the vault. The direct owner approval binds the initiating client, environment, expected seller and a digest of current configuration and credentials. The SQL state binds the same version. Rotation invalidates outstanding approvals, pending consent and cached access. The service bridge cannot approve either eBay capability that requires the owner.
- The callback consumes one hashed, ten-minute state and requires the expected user ID from the [Identity API](https://developer.ebay.com/api-docs/master/commerce/identity/openapi/3/commerce_identity_v1_oas3.json) before storage. Consent requests basic identity read access and omits fulfillment. Sandbox identity is simulated. Offline tests establish no live account ownership.
- Migration `0015` adds the state table and a shared, fixed-window callback limit of 60 attempts per minute. Caller codes never enter the global redaction registry. The eBay path refuses operation once its redaction budget is exhausted. The HTTP handler returns generic, uncached pages. Before any rollout, independently verify that ingress and hosting logs omit callback queries.

## Mutation hold

The only accepted non-GET input is a local, single-offer preview. A valid preview is returned alongside `ebay_writes_disabled` and never creates an actionable approval. It requires a single fixed-price US offer, quantity one, a USD price from 0.01 through 500.00, a SKU, category and three policy references. Query parameters and additional fields are refused. Policy references are marked unverified. Nothing infers shipping or return terms.

The broker cannot independently prove comics membership, policy terms or current listing price at publication. A durable 25-per-day reservation and idempotent reconciliation of uncertain upstream outcomes are also outstanding. Until all are independently verified the executable limit is **zero**. A client-provided manifest, flag or approval cannot lift that restriction.

## Review checks

Run `npm run typecheck` and the offline Node tests in `src/lib/vault`, `src/lib/vault/v2` and `scripts/migration-plan.test.mjs` with live test switches off. Use only the in-memory vault, simulated network responses and PGlite. No service deployment, credentials, real consent, owner scope grants or purchases are needed for this review.
