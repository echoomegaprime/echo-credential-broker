# `entry_create_key`: a service makes a key, the vault keeps it

Keys used to reach the vault by hand: make one on a website, copy it, paste it
into a card. `entry_create_key` removes the copying. The broker asks the service
for a new key and stores the answer as a new entry. Nobody sees the key.

Code: `src/lib/vault/v2/entry-create-key.ts` and `entryCreateKeyPlan` in
`src/lib/vault/v2/gateway.ts`. Tests: `src/lib/vault/v2/entry-create-key.test.ts`.

## Which route to use

| The key comes from | Use |
| --- | --- |
| A service with an API for making keys | `entry_create_key` |
| One of our own machines (a file or a generated key) | `scripts/vault-import-push.mjs` ([credential-import.md](./credential-import.md)) |
| A website with no such API | A card: `entry_add_card` or `entry_request_card` |

To hand a stored key on to another service, use
[`entry_transfer`](./entry-transfer.md).

## Input

```
entry_create_key {
  site: "x.ai", account: "management",
  method: "POST", host: "management-api.x.ai",
  url_path: "/auth/teams/<teamId>/api-keys",
  body: { name: "phone-agent", acls: ["api-key:endpoint:*", "api-key:model:*"] },
  secret_path: "apiKey", id_path: "apiKeyId",
  new_account: "phone-agent",
  task: "Key for the phone agent"
}
```

> The xAI path and the `apiKey` field come from xAI's Management API pages,
> read on 2027-01-01. `apiKeyId` was not confirmed there. Check the provider's
> current documentation before each use: every approved call makes a real key.

| Argument | Meaning |
| --- | --- |
| `site`, `account`, `kind` | The entry that authenticates the request (`api_key`, `oauth_token` or `password`). |
| `method`, `host`, `url_path`, `body`, `auth` | The request. `host` is the site, `api.<site>`, or an official key-management host listed in `KEY_HOSTS`. Adding one is a code change. |
| `secret_path` | The field of the JSON answer that holds the new key. |
| `id_path` | Optional: the field with the provider's own id of the key, returned so the key can be revoked. |
| `new_account`, `new_kind`, `new_purpose` | The new entry. It always gets the same site. |

## What you approve

Every call needs its own approval on Telegram. The prompt starts with CREATE and
shows the URL, the entry used, the name the key is stored under, the start of
the request body (the key's permissions are in there) and the task. The approval
is tied to all of it.

## What comes back

| Result | Meaning |
| --- | --- |
| `ok` | The new entry's metadata and `provider_key_id`. The rest of the answer is not returned. |
| `entry_exists` | That site, account and kind is taken. Nothing was asked or sent. |
| `site_rejected_credential`, `site_forbidden`, `site_refused` | The service said no. The redacted answer is included. |
| `key_not_found_in_answer` | The service answered 2xx but `secret_path` held no key. `answer_fields` lists field names, never values. |
| `key_created_not_stored` | The service made a key and the vault could not store it, after two tries. |

`key_may_exist: true` means a live key may exist that the vault does not hold.
Revoke it at the provider before trying again.

## Limits

- The new key must be one printable string of 8 to 4,096 characters without spaces.
- No ESH grant covers this tool.
- It makes keys. It does not revoke them or roll them over
  ([rotation-and-delete.md](./rotation-and-delete.md)).
