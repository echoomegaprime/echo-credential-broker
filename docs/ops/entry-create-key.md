# `entry_create_key`: a service makes a key, the vault keeps it

Keys used to reach the vault by hand: make one on a website, copy it, paste it
into a card. `entry_create_key` removes the copying. The broker asks the service
for a new key and stores it as a new entry. No person and no agent sees the key.

Code: `src/lib/vault/v2/entry-create-key.ts` (recipes, storing) and
`entryCreateKeyPlan` in `src/lib/vault/v2/gateway.ts`. Tests:
`src/lib/vault/v2/entry-create-key.test.ts`.

## Which route to use

| The key comes from | Use |
| --- | --- |
| A service with a recipe here (today: x.ai) | `entry_create_key` |
| One of our own machines (a file or a generated key) | `scripts/vault-import-push.mjs` ([credential-import.md](./credential-import.md)) |
| Anywhere else | A card: `entry_add_card` or `entry_request_card` |

To hand a stored key on to another service, use
[`entry_transfer`](./entry-transfer.md).

## Input

```
entry_create_key {
  service: "x.ai", account: "management",
  team_id: "<the team's UUID>",
  permissions: ["api-key:model:*", "api-key:endpoint:*"],
  new_account: "phone-agent",
  task: "Key for the phone agent"
}
```

For x.ai, `account` must be an entry that holds a **management key** (xAI
Console, Management Keys page). An inference key gets a 401.

## Why the agent cannot choose the address or the field

Each service is a recipe in the code: one address, one request shape, one answer
field for the key, one for its id, and the form a key must have. An agent that
could name the field could ask for the key under another name and read it in the
result. An agent that could write the body could hide a permission past the end
of the approval prompt.

To add a service, add a recipe and its tests, and link the provider's page that
documents the fields.

## What you approve

Every call needs its own approval on Telegram. The prompt starts with CREATE and
shows the service, the key's name, the team and every permission, the entry used
and the name the key is stored under. A request that does not fit in the prompt
is refused, and so is one where a name or permission looks like a secret, because
the prompt would mask it. The approval is tied to all of it.

A seat's envelope still limits this tool: it counts as `entry.use` at T3. No ESH
grant and no service envelope can replace your approval.

## What comes back

| Result | Meaning |
| --- | --- |
| `ok` | The new entry's metadata and `provider_key_id`. |
| `entry_exists` | The vault already has an entry with that name. Nothing was asked or sent. |
| `site_rejected_credential`, `site_forbidden`, `site_refused` | The service said no. The entry that was used is not flagged. |
| `key_not_found_in_answer` | The service answered 2xx without a key of its own form. |
| `key_created_not_stored` | The service made a key and the vault could not store it, after two tries. |
| `ledger_unavailable` with an `entry` | The key is stored and works, but its own ledger row is missing. The used entry's row says `key_stored_unledgered`. Do not make the key again. |

The service's answer is never returned, whatever the status. The one exception is
the key's id (a UUID), as `provider_key_id`, so you can find the key at the service.

`key_may_exist: true` means a live key may exist that the vault does not hold.
Revoke it at the service before trying again. It is `true` after any 2xx without
a stored key, any 3xx or 5xx, and a connection lost after sending.

## Limits

- It makes keys. It does not revoke them or roll them over
  ([rotation-and-delete.md](./rotation-and-delete.md)).
- Two calls approved at the same moment for the same name make two keys. One is
  stored; the other is reported as `key_created_not_stored`.
