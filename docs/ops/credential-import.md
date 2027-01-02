# Importing existing credentials

Cards are for one credential at a time. This is for the first load: every
credential already sitting in files on a node becomes a vault entry, without
anyone typing it and without the value appearing in any output.

It runs **on the node that holds the files**, as the vault's user, with the
vault's environment. Each node imports its own files.

## What it does

1. **Scan** (`scripts/credential-scan.mjs`) walks the roots you give it and
   writes a manifest of references: path, line, detector, the variable name, the
   length and a keyed fingerprint. No values.
2. **Preview** (`scripts/vault-import.ts`, no `--apply`) turns the manifest into
   a plan, reads each secret back to confirm it is still there, and writes a
   report. Nothing is stored.
3. **Import** (`--apply`) stores each secret in the vault backend, records the
   entry and writes one ledger row per entry (capability `vault.entry.import`).

A secret is read from its file and handed to the vault backend inside one
process. It is registered for redaction first. It is never printed, logged,
written to the report or returned.

## Run it

On the vault host (FORGE), from the app directory:

```bash
cd /mnt/storage/echo-vault-v2/app
set -a && . /home/forge/echo-vault-v2.env && set +a   # the env file the service unit loads
NODE=/home/forge/.nvm/versions/node/v22.23.1/bin/node  # the node the service runs on (22.6 or newer)
mkdir -p ~/vault-import && chmod 700 ~/vault-import

$NODE scripts/credential-scan.mjs --root /home/forge --out ~/vault-import/scan.json

$NODE --experimental-strip-types scripts/vault-import.ts \
  --manifest ~/vault-import/scan.json --report ~/vault-import/preview.json

$NODE --experimental-strip-types scripts/vault-import.ts \
  --manifest ~/vault-import/scan.json --report ~/vault-import/report.json --apply
```

Those paths are FORGE's. Elsewhere, use the `EnvironmentFile` and the node binary from
`systemctl cat echo-vault-v2.service`.

| Option | Effect |
| --- | --- |
| `--apply` | Store the entries. Without it the run is a preview. |
| `--include-generic` | Also import `KEY=value` findings whose variable name names a known service (for example `TWILIO_AUTH_TOKEN`). Off by default because these are guesses. |
| `--only-site <site>` | Repeatable. Import these sites only. |
| `--hmac-key-file <file>` | The node key the manifest was written with, if not the default `~/.echo-vault-scan/hmac.key`. |

## Other nodes

A node other than the vault host cannot run `vault-import.ts`: the importer
needs the vault's database and backend, and the vault's environment is not
copied to other machines. Instead the node pushes its own credentials to the
vault, after you approve that node.

Copy two files to the node, into the same folder: `scripts/credential-scan.mjs`
and `scripts/vault-import-push.mjs`. Node 18 or newer, no install.

```bash
cd /path/to/those/two/files
node vault-import-push.mjs --root /home/me            # preview: nothing stored
node vault-import-push.mjs --root /home/me --apply    # import
```

On Windows, from PowerShell:

```powershell
cd C:\path\to\those\two\files
node vault-import-push.mjs --all-drives --apply
```

What happens:

1. The node scans itself (references only).
2. You get **one Telegram prompt**: the node's name, how many credentials, preview
   or import, and a six-character pairing code. The script prints the same code.
   Approve only if they match a run you started.
3. The node sends each distinct secret to the vault over HTTPS. The vault stores
   it with the same code a local import uses, so naming, statuses and
   de-duplication are identical.

The channel is write-only: no response ever contains a secret. A session is
bound to the node name, the count you were shown and the mode; it stays open at
most 30 minutes and accepts at most that many credentials. The script refuses a
vault address that is not `https` (plain `http` only for a vault on the same
machine). The vault accepts at most 8 import prompts per hour in total.

| Script result | Meaning |
| --- | --- |
| `approval_pending` (it waits) | You have not tapped Approve yet. |
| `approval_denied` | You tapped Deny. Nothing was sent. |
| `session_expired` / `session_closed` | The 30 minutes ran out, or the run already finished. Start again. |
| `too_many_import_requests` | More than 8 prompts in the last hour. Wait and retry. |
| `over_plan` (count) | The node tried to send more than the approved count; the extras were not stored. |

One approval covers at most 2000 credentials. A node with more is sent as
consecutive sessions in the same run, each with its own prompt and pairing code.

Every item a node submits counts against the approved number, including items
the vault rejects as malformed. A session can never make the vault hold more
secrets than the count you approved.

## What you see

stdout is one line of counts:

```json
{"ok":true,"dry_run":false,"planned":41,"imported":38,"exists":0,"already_stored":2,"source_unreadable":1,...}
```

The report file (mode 0600, stays on the node) lists every planned entry with
its label, status and `path:line`, and every finding that was not imported with
the reason. It holds no secret value.

| Status | Meaning |
| --- | --- |
| `imported` | Stored. The entry is active. |
| `would_import` | Preview only: this would be stored. |
| `exists` | An entry with this site, account and kind is already there. |
| `already_stored` | Another entry of the same site and kind already holds this exact secret (compared against the stored secret, not just its short fingerprint). |
| `source_unreadable` | The file or line no longer holds the secret the scan recorded. Scan again. |
| `secret_out_of_range` | Shorter than 8 or longer than 4096 characters. |
| `vault_unavailable` | The vault backend could not be reached. Nothing was stored for this entry. |
| `store_unavailable` | The entry database could not be read for this entry. Nothing was stored for it; run again. |
| `identity_conflict` | Both the planned account name and its fingerprint-suffixed form are taken by other secrets. Enter this one on a card. |
| `store_failed` | The entry row could not be written; the secret was taken back out of the backend. |

| Skipped finding | Why |
| --- | --- |
| `private_key_file` | A private key file, not a token. Not imported. |
| `vault_own_token` | One of the vault's own tokens. |
| `jwt_unattributed` | A JWT with no service attached; usually short-lived. |
| `url_credentials` | A password inside a URL. Enter it on a card with its real site and account. |
| `generic_not_requested` | A `KEY=value` guess; pass `--include-generic`. |
| `unknown_provider` | A `KEY=value` guess whose name does not identify a service. Use a card. |
| `provider_not_selected` | Outside `--only-site`. |

## Naming

- **Site** is the provider the scanner recognised (`github.com`, `google.com`, ...).
- **Account** is the variable the secret was assigned to, lower-cased
  (`YOUTUBE_API_KEY` → `youtube_api_key`). With no variable it is
  `imported-<8 hex>`.
- **Purpose** is `import <node>/<file>`.
- **Kind** is `api_key`.

Rename an entry afterwards from the owner console. The same secret found in
several files is one entry; the report lists every place it was found.

## Running it twice

Safe. An entry that already holds the secret is `exists`, an identical secret
under another account is `already_stored`, and one failed entry does not stop the
rest.

The same variable name on two nodes with two different secrets is two
credentials. The second is stored under the account with eight characters of
its scan fingerprint appended (`youtube_api_key-1a2b3c4d`), never dropped.

## What it does not do

- It does not change or delete the source files. The credentials are still on
  disk afterwards; removing them is a separate, deliberate step.
- It does not grant any client the use of an imported entry. `entry_use` still
  needs the owner's consent per entry, host and path, exactly as for a
  card-entered entry.
- It does not import passwords, cookies, private keys or URL credentials. Those
  go through a card.

## The old Cloudflare vault

`scripts/vault-import-cloudflare.ts` imports the old vault (worker
`echo-vault-api`, D1 `echo-master-vault`). It runs on the vault host like the
scan importer and uses the same storing, dedup and ledger path.

It reads the old vault through the old worker's own API (`/list`, then
`/get?id=…&reveal=true`), so the worker does the decrypting and the D1
encryption key is never needed. The worker's API key is taken by reference:
`--api-key-env NAME` (a variable of the process) or `--api-key-service name`
(a Master Vault entry on the gate). It is never an argument.

```
cd /mnt/storage/echo-vault-v2/app
node --experimental-strip-types scripts/vault-import-cloudflare.ts --report ~/vault-import/cf-preview.json
node --experimental-strip-types scripts/vault-import-cloudflare.ts --report ~/vault-import/cf-report.json --apply
```

- A `password` column becomes an entry of kind `password`, an `api_key` column
  kind `api_key`. The account is the old row's username, else the service name.
- The site comes from the old row's service: a URL or domain as written, or a
  known service name (`Twilio` → `twilio.com`). A service that names no known
  site is skipped as `unknown_provider`; `--include-unmapped` imports it under
  `<service>.legacy-vault.invalid`, which matches no real host until renamed.
- Notes and tags of the old rows are not read.
- The old worker allows 60 requests a minute, so the run takes about one second
  per row. It writes one audit row per read in the old vault and changes nothing
  else there.
- Failure codes on stdout: `source_key_not_found`, `source_key_rejected`,
  `source_unavailable` (the old worker answered with an error, for example when
  the D1 daily read limit is spent), `source_unreachable`, `gate_unavailable`.

## One copied key

For a single key from a web page, use [vault-clip.md](./vault-clip.md). It uses this same channel with a
`target` (site and account): the prompt names the entry, and the vault stores the key under that exact
name or not at all. An empty `items` list asks whether the owner has approved yet and stores nothing.
