# echo-credential-broker — repo notes

ECHO Vault credential broker (v2; the Vault 4 layer sits behind the
`ECHO_VAULT_V4_ENABLED` flag). Live: https://credbroker.echo-op.com —
MCP at `/api/mcp`, OAuth 2.1 authorization-code + PKCE.

Core invariant: agents may USE credentials through broker-injected
requests; agents may never READ credential values. No tool returns a
secret.

## Build / test

- Build: `NITRO_PRESET=node-server npm run build`
- Typecheck: `npx tsc --noEmit`
- Vault suite: `npm run test:vault`
- Fixtures hold synthetic values only: fake credentials are assembled
  at runtime from fragments or loaded from `*.vectors.json` /
  `*.fixture.json` data files, never stored as token-shaped literals.

## Deploy

- FORGE checkout `/mnt/storage/echo-vault-v2/app`, systemd unit
  `echo-vault-v2.service`. The build runs the additive SQL migrator;
  the prior build output is kept as `.output.pre-*` for rollback.
- Vault 4 stays inert unless `ECHO_VAULT_V4_ENABLED=1`; the activation
  sequence is in `docs/VAULT4.md`.

## Layout

- `src/lib/vault/v2/` — gateway, entries, approvals, cards.
- `src/lib/vault/v4/` — ESH grant gate, envelopes, service consumption.
