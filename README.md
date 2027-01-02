# Echo Vault — credential broker MCP (v2)

**Agents may USE credentials. Agents may NEVER READ credentials.**

Agents ask for actions, not secrets. A client connects with OAuth, each tool call is judged by a policy engine, risky calls wait for the owner's tap on Telegram, the broker performs the action with the credential injected server-side, and every call lands in a hash-chained ledger. No tool, log line, ledger row or Telegram message carries a secret value.

Repo: [echoomegaprime/echo-credential-broker](https://github.com/echoomegaprime/echo-credential-broker)

## How a call is handled

```
client ──Bearer token──▶ /api/mcp ─▶ dispatchTool ─▶ policy ─┬─ deny      → ledger, refuse
(stdio: local process)                                       ├─ escalate  → Telegram approval, then retry with approval_id
                                                             └─ allow     → run with injected credential → ledger
```

There is no self-asserted caller any more: `x-echo-agent` and similar headers are ignored.

## Tiers

| Tier | Meaning | What happens | Examples |
| --- | --- | --- | --- |
| 0 | Read | Runs if the client holds the scope | `vault_list`, `github_get_file`, `entry_list`, `audit_list`, GET via `provider_request` |
| 1 | Reversible write, in scope | Runs if the client holds the scope | `github_create_branch`, file write on an `agent/*` branch, `github_create_draft_pr`, `entry_request_card` |
| 2 | Hard to undo, or unknown | `approval_required` → owner approves that exact request on Telegram → call again with `approval_id` (single use, 10 minutes) | `github_repo_transfer`, file write on any other branch, any non-GET via `provider_request` / `credential_use` / `entry_use`, every `entry_transfer` |
| 3 | Human only | Always refused (admin tools: allowed only for the owner — the local stdio process or a passkey console session) | reveal / rotate / revoke a secret, Stripe writes, any `get_secret`-like tool name, the `admin_*` tools for any remote client |

Scopes are `<namespace>.<read|write>`: `github.*`, `cloudflare.*`, `openai.*`, `xai.*`, `stripe.read`, `vault.read`, `vault.write`, `audit.read`. No scope implies another. The owner can tighten policy per client with `ECHO_VAULT_POLICY_FILE` (rules can only make things stricter).

## Credential entries and cards

A site can have several accounts (for example `github.com — echoomegaprime` and `github.com — bmcii1976`). Each is an **entry**: metadata in the database, the secret only in the canonical vault.

1. An agent that needs a credential calls `entry_request_card`. It gets a `card_id`, nothing else.
2. The owner gets a single-use link on Telegram (30 minutes), opens it and types the secret. It goes straight to the vault. In a chat app that supports MCP Apps the same card also appears inside the chat (`entry_request_card` / `entry_add_card`), and the value goes from the widget to the vault, never through the model. See [docs/IN-CHAT-CARD.md](docs/IN-CHAT-CARD.md).
3. The agent calls `entry_use` with `{site, account, method, url_path, task}`. The broker makes one HTTPS request to that entry's own site (the site or `api.<site>`), injects the secret, and returns the status and a redacted body.
   - First read-only use of an entry by a client at a given host and path: one Telegram approval, remembered as a **narrow grant** scoped to that entry, host and path (and anything under it). Later GET/HEAD to that host at that path or under it run without a prompt, until the grant expires (`ECHO_VAULT_GRANT_TTL_MS`, default 24 h) or its uses run out (`ECHO_VAULT_GRANT_MAX_USES`, default 500). A sibling path, a different host, an expired or spent grant each prompt again. Revoke with `revokeEntryGrant(client_id, entry_id)` or the `admin_revoke_grant` tool.
   - Any other method: approved per request, every time; it never consults or creates a grant.
   - `api_key` / `oauth_token` entries are sent as a bearer token; `password` entries as HTTP Basic with the account name. There is no form login or 2FA handling.
   - `cookie` entries hold one account's browser session (the owner pastes the cookies, or an extension submits them to the card link) and are sent as a `Cookie` header chosen per host and path; rotated session cookies are stored server-side and never returned. See [docs/ops/cookie-entries.md](docs/ops/cookie-entries.md).
   - A **401** from the site flags that one entry for re-entry (`site_rejected_credential`); request a new card with its `entry_id`. A **403** returns `site_forbidden` and leaves the entry active (it is a scope/rate problem, not a bad credential).

`entry_transfer` hands a stored credential to another service you also have an entry for, without the agent seeing either one: the destination entry authenticates one POST/PUT/PATCH to its own site, and the source entry's secret replaces the `{{vault:source}}` placeholder in one field of the JSON body. Every call needs your approval (the prompt says TRANSFER and names both entries, the URL and the field), and the destination service keeps a copy afterwards. See [docs/ops/entry-transfer.md](docs/ops/entry-transfer.md).

`entry_create_key` asks a service (today: x.ai) to make a new key and stores it as a new entry, so nobody copies or pastes it. The address, request and answer field are fixed in the code. Every call needs your approval (the prompt says CREATE and shows the name, team and every permission). Neither the key nor the service's answer is returned. See [docs/ops/entry-create-key.md](docs/ops/entry-create-key.md).

`entry_inject` with `{site, account?, target_origin, mode, injector_id?, task}` asks for a credential to be placed into the **owner's own browser** by an enrolled injector (the owner's browser extension): `mode: "cookies"` sets a cookie entry's session cookies for `target_origin`, `mode: "field"` types a password entry's password into a login field. `target_origin` must be `https://<host>` on the entry's own site or a subdomain. Tier 2 with no standing grant: **every** call needs a Telegram approval, and the approved retry returns a single-use ticket (120 s) and metadata — never the credential. The injector redeems the ticket at `POST /api/injector/redeem` and receives the credential sealed to its P-256 public key (ECDH-ES + HKDF-SHA256 + AES-256-GCM); the agent, the ledger and the database only ever hold hashes. Owner steps and threat model: [docs/ops/injector-channel.md](./docs/ops/injector-channel.md); wire contract: [docs/ops/injector-contract.md](./docs/ops/injector-contract.md).

The owner has admin tools: `admin_list_clients`, `admin_set_client_scopes`, `admin_revoke_client`, `admin_list_grants`, `admin_revoke_grant`, `admin_list_entries`, `admin_set_rotation`, `admin_rotate_entry`, `admin_rotation_due`, `admin_delete_entry`, `admin_request_reentry`, `admin_purge_entry`, `admin_anchor_now`, `admin_verify_anchor`, `admin_digest_now`, `admin_enroll_injector`, `admin_list_injectors`, `admin_revoke_injector`. They run for two identities only: the local stdio process and a passkey session of the owner console. Every OAuth and workload client is refused (tier 3).

## Owner console

`/console` is a passkey-gated web console for the owner: clients, consent grants, entries (rotation, re-entry card, soft delete, purge), the audit ledger (verify, anchor), the digest, and passkeys and sessions. It is off until `ECHO_VAULT_CONSOLE_ORIGIN` is set. The first passkey is enrolled with a one-time code minted over local stdio (`admin_console_bootstrap`); destructive actions need a fresh passkey confirmation. It never shows, copies or exports a stored secret. Procedure, rules and threat model: [docs/ops/owner-console.md](./docs/ops/owner-console.md).

## Operations

| Topic | Page | Runner |
| --- | --- | --- |
| Owner console (passkeys, bootstrap, recovery) | [docs/ops/owner-console.md](./docs/ops/owner-console.md) | — |
| Rotation policies, auto-rotation, soft delete and purge | [docs/ops/rotation-and-delete.md](./docs/ops/rotation-and-delete.md) | `npm run vault:rotate-due` |
| Ledger anchoring to Telegram (detects truncation and rewrites) | [docs/ops/ledger-anchor.md](./docs/ops/ledger-anchor.md) | `npm run vault:anchor` |
| Daily audit digest | [docs/ops/daily-digest.md](./docs/ops/daily-digest.md) | `npm run vault:digest` |
| Shared, durable rate limits | [docs/ops/rate-limits.md](./docs/ops/rate-limits.md) | — |
| DNS pinning for `entry_use` | [docs/ops/dns-pinning.md](./docs/ops/dns-pinning.md) | — |
| Vault clip: a copied key goes to the vault, unseen by the agent | [docs/ops/vault-clip.md](./docs/ops/vault-clip.md) | — |
| `entry_transfer`: hand a credential to another service | [docs/ops/entry-transfer.md](./docs/ops/entry-transfer.md) | — |
| `entry_create_key`: a service makes a key, the vault keeps it | [docs/ops/entry-create-key.md](./docs/ops/entry-create-key.md) | — |
| Tool test coverage and opt-in live tests | [docs/ops/test-coverage.md](./docs/ops/test-coverage.md) | — |

Pass runner arguments after `--`, for example `npm run vault:digest -- --from 2026-11-13`.

## Connect a client (remote, OAuth)

1. Add `https://<your-host>/api/mcp` as a remote MCP server / custom connector in Claude, ChatGPT or Grok. No header, no API key.
2. The client discovers `/.well-known/oauth-protected-resource`, registers itself and opens the authorize page.
3. Approve the connection on Telegram. The first approval fixes the client's scopes.
4. The client now has a one-hour access token (refresh rotates). Revoke a client with `revokeClient(client_id)`.

Server-side services use a workload token instead (`ECHO_VAULT_WORKLOAD_TOKENS_FILE`) on `/api/mcp` or `/api/rest/tool`.

## Run locally (stdio)

```bash
git clone https://github.com/echoomegaprime/echo-credential-broker.git
cd echo-credential-broker
npm install
cp .env.example .env
npm run mcp      # stdio MCP; state persists in .vault-data/
npm run dev      # HTTP server on :8080
npm test         # all tests, no network
```

The stdio process is trusted as far as the OS user who started it. Its scopes come from `ECHO_VAULT_LOCAL_SCOPES` (default: read-only). Run one stdio process per data directory, or set `DATABASE_URL`.

## Environment

| Variable | Needed for | Purpose |
| --- | --- | --- |
| `ECHO_SDK_API_KEY` | everything | Server-only key for the canonical vault gate |
| `ECHO_SDK_GATE_URL` | optional | Vault gate URL |
| `DATABASE_URL` | deployed server | Postgres for OAuth clients, approvals, entries, grants and the ledger |
| `ECHO_VAULT_DATA_DIR` | optional | Directory for the embedded database when `DATABASE_URL` is unset (default `.vault-data` under plain node) |
| `ECHO_VAULT_PUBLIC_URL` | OAuth, cards | Public https origin of this server |
| `TELEGRAM_BOT_TOKEN` | approvals, cards | Bot that messages the owner |
| `ECHO_VAULT_APPROVER_TELEGRAM_ID` | approvals, cards | The owner's numeric Telegram user id |
| `ECHO_VAULT_CARD_DELIVERY` | optional | `both` (default), `chat` (no Telegram message) or `telegram` (no in-chat card) |
| `ECHO_VAULT_CARD_WIDGET_ORIGINS` | optional | Comma list of origins allowed to submit the in-chat card (`https://*.suffix`, `null`); default any https origin |
| `ECHO_VAULT_APPROVAL_HMAC_KEY` | approvals | ≥ 32 chars; signs the Approve / Deny buttons |
| `ECHO_VAULT_TELEGRAM_WEBHOOK_SECRET` | approvals | Secret Telegram echoes on every webhook call |
| `ECHO_VAULT_LEDGER_HMAC_KEY` | recommended | ≥ 32 chars; set before the first ledger row |
| `ECHO_VAULT_ANCHOR_KEY` | recommended | ≥ 32 chars; HMAC key for ledger anchor lines (unset: anchors are sent unsigned) |
| `ECHO_VAULT_DIGEST_DENIAL_BURST` | optional | Denials by one client in a digest window that count as a burst (default `10`) |
| `ECHO_VAULT_CONSOLE_ORIGIN` | owner console | Exact https origin of the console; also the WebAuthn origin and RP ID. Unset: `/console` answers 503 |
| `ECHO_VAULT_CONSOLE_ALLOW_LOCALHOST` | development | `1` allows an `http://localhost:<port>` console origin |
| `ECHO_VAULT_GRANT_TTL_MS` | optional | Lifetime of an entry consent grant in ms (default `86400000` = 24 h) |
| `ECHO_VAULT_GRANT_MAX_USES` | optional | Max un-prompted reads per consent grant (default `500`; `unlimited` for no cap) |
| `ECHO_VAULT_POLICY_FILE` | optional | JSON rules per client (allowlists, rate limits, raised tiers) |
| `ECHO_VAULT_WORKLOAD_TOKENS_FILE` | optional | Hashed tokens for server-side services |
| `ECHO_VAULT_LOCAL_SCOPES` | stdio | Comma list of scopes for the local client |
| `ECHO_AGENT` | stdio | Name of the local client in the ledger (`local:<name>`); grants nothing |
| `ECHO_VAULT_GITHUB_APP_ID_REF`, `ECHO_VAULT_GITHUB_APP_KEY_REF`, `ECHO_VAULT_GITHUB_INSTALLATIONS` | optional | GitHub App for short-lived installation tokens |
| `ECHO_VAULT_OAUTH_MAX_CLIENTS`, `ECHO_VAULT_OAUTH_MAX_PENDING` | optional | Registration limits |
| `ECHO_VAULT_CONSOLE` | optional | `local` enables the legacy read-only page at `/` (no login, read scopes, no admin tools). Only on a private host |
| `ECHO_VAULT_MIGRATIONS_DIR`, `ECHO_VAULT_DEBUG` | optional | Migrations path override; debug logging |
| `ECHO_VAULT_LIVE_TESTS`, `ECHO_VAULT_LIVE_GITHUB`, `ECHO_VAULT_LIVE_CLOUDFLARE`, `ECHO_VAULT_LIVE_OPENAI`, `ECHO_VAULT_LIVE_XAI`, `ECHO_VAULT_LIVE_STRIPE`, `ECHO_VAULT_LIVE_<PROVIDER>_REF`, `ECHO_VAULT_LIVE_CLOUDFLARE_ZONE_ID` | tests only | Opt-ins for the live provider tests ([docs/ops/test-coverage.md](./docs/ops/test-coverage.md)) |

Deployment checklist: [docs/DEPLOY.md](./docs/DEPLOY.md). Client setup: [docs/INSTALL.md](./docs/INSTALL.md). Security rules: [SECURITY.md](./SECURITY.md).

## Stack

TanStack Start · Vite · Postgres / PGlite · MCP JSON-RPC (`/api/mcp` Streamable HTTP + stdio).

Echo Prime Technologies.
