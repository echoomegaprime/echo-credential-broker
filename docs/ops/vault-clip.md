# Vault clip: a copied key goes to the vault, unseen by the agent

Most services show a new key once, on a web page, with a Copy button. Vault clip
lets an agent do the whole job without reading the key: a shield hides it on the
page, a helper takes it from the clipboard, and the owner approves on Telegram.

| The key comes from | Use |
| --- | --- |
| A web page with a Copy button | Vault clip (this page) |
| A key already in a file on one of our machines | [credential-import.md](./credential-import.md) |
| Something only the owner can see or type | `entry_add_card` |

## Steps for an agent

1. Look for the entry with `entry_list` first. Pick an account name that is free.
2. Open the provider's key page. Run `scripts/vault-clip/shield.js` in it. It must answer `shield on`.
3. Call `echo.vault.clip_in {site, account}`. Wait for `state: armed`.
4. Make the key. Click the green "Copy key to Vault" button (`#echo-vault-copy`). If it does not show, click the page's own Copy button.
5. Call `echo.vault.clip_status`. At `waiting_for_owner`, tell the owner the pairing code.
6. At `stored`, close the key dialog, then prove the key with a harmless `entry_use`.

Prefer the green button: a page's own button may copy from text that the shield has replaced with dots.
The helper refuses dots, so nothing wrong is stored. If the page reloads, the shield is gone. Run it
again before looking at the page. A key without a known prefix that was already on the page is then
hidden but not offered: if neither button gives it, the key has to be made again.
If the owner copied the key himself, skip the shield and use `take_current: true`.

## What the agent gets back

| State | Meaning |
| --- | --- |
| `armed` | Waiting for the next copy. Copies that are not a key for that site are left alone. |
| `asking_owner` | A key was taken. The vault is being asked to prompt the owner. |
| `waiting_for_owner` | The key is held in memory and the clipboard is wiped. Shows the pairing code. |
| `stored` | The entry exists. |
| `already_stored` | The vault already had this same key. |
| `check_vault` | The answer was lost, so it may or may not be stored. Look with `entry_list` before trying again. |
| `preview_ok` | A preview went through every step. Nothing was stored. |
| `name_taken` | Another key has that name. Nothing was stored. |
| `denied`, `expired`, `nothing_copied`, `cancelled`, `failed` | Nothing was stored. |

`key_on_clipboard: true` means the key is on the clipboard, so it need not be made again. It is wiped
after 10 minutes, by the next start that does not take it, or when the program is stopped, unless
something newer was copied. If the program is killed by force in those 10 minutes (Task Manager, or
ending the scheduled task), the key stays on the clipboard until something else is copied. After `denied` the key is dropped: revoke it at the service.

## What protects the key

- The caps take a site, an account and a few options. There is no field for a key, and unknown fields are refused.
- The vault address is fixed in the code.
- The owner approves every transfer. The key leaves the machine only after that.
- A vault that does not name the entry in the prompt is not used (`vault_too_old`).
- The approval is bound to the site and account shown. The vault refuses any other name.
- No state, error or log line contains the key, its length or any part of it.
- The HTTP side listens on one private address, answers only the gate's address and refuses browser pages.

## What it does not protect against

This keeps a key out of an agent's view and out of its transcript. It is not a wall
against an agent that sets out to steal a key. An agent with a shell or page scripts
on the same machine could read the clipboard or ask the page.

The shield does not hide:

- a key in another frame, in a shadow root closed before the shield ran, or split over several elements
- a key that is a UUID, all letters, all digits, or has no known prefix and no mix of cases and digits
- an unprefixed key in a field that can be edited, or any key in a hidden field or a password field that can be edited
- an unprefixed key that is only in an attribute, such as `data-clipboard-text` (it shows only in the page's source)
- the same key in a web address or in a script block

Clipboard history or another clipboard program would keep its own copy.

## Running it

Windows, Node 20 or newer, in the owner's own desktop session, because the clipboard
belongs to it. Copy `clipboard.ps1`, `shapes.mjs`, `transfer.mjs`, `vault-clip.mjs` and `shield.js`
to one folder.

```powershell
node vault-clip.mjs run --site x.ai --account phone-agent            # one transfer, by hand
node vault-clip.mjs run --site x.ai --account test --preview         # the same, stores nothing
node vault-clip.mjs serve --listen <private ip>:8978 --allow <gate ip>   # for the SDK caps
```

On QUENCH `serve` runs as the scheduled task `EchoVaultClip`, started at logon. Send its output to a file:
a hidden console that nobody reads blocks the first line it prints, and then the helper answers nothing.

The caps are in `scripts/vault-clip/caps/`. Register each with the gate's `cap_register.py`. Their
`target_node` is `local`, because the gate has no name for QUENCH. `clip_in` is tier 2 by the
owner's decision of Jan 1, 2027: tier 3 would ask for an authenticator code on every call, and he already
approves each transfer on Telegram.
Tests: `scripts/vault-clip/*.test.mjs`.

**Undo:** stop the `serve` process and retire the three caps. The vault's own change is
optional fields on the import channel; older callers are unaffected either way.
