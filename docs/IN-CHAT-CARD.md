# In-chat entry card

The entry card lets the owner type or paste a credential **inside the chat**, in an MCP Apps widget, instead of opening the single-use Telegram link. The Telegram path is unchanged and stays the default fallback.

The rule that shapes every decision here is the vault's core rule: **agents may use credentials and may never read them.** The typed value goes from the widget to the vault over one HTTPS request. It is never in a tool argument the model writes, a tool result, a log line, an audit row, a URL, browser storage, or anything the host forwards to the model.

## Design in brief

1. `entry_request_card` (and the new `entry_add_card`) create the same pending card as before and declare `_meta.ui.resourceUri = "ui://echo-vault/entry-card"`. The model gets back only a `card_id`, as today.
2. A host that supports MCP Apps fetches that resource with `resources/read` and renders it in a sandboxed iframe. The page is static: it carries no card data and no secret.
3. The widget reads `card_id` from the tool result it is handed, makes a random 256-bit **verifier**, and calls the app-only tool `entry_card_open` with `{card_id, challenge = base64url(sha256(verifier))}`.
4. The server mints a random 256-bit **capability** bound to that card and challenge, stores only its hash (migration `0014_vault_card_caps.sql`), and returns it in the tool result `_meta`, never in `content` or `structuredContent`. The widget also gets the non-secret card view (site, account, purpose, reason, requesting client).
5. The owner types the value. The widget POSTs `{card_id, cap, verifier, secret}` straight to `POST /api/card/redeem` on the vault origin. The host sees none of it.
6. The server checks cap and verifier (constant time), then runs the same claim, validate, encrypt, store, ledger path as the Telegram form. The cap is spent on success. The reply carries only metadata: label, fingerprint, length.
7. The widget sends the host one fixed line (`ui/message`) saying the card was saved or cancelled. It contains no value.
8. `ECHO_VAULT_CARD_DELIVERY` selects `both` (default), `chat` or `telegram`.

## Questions this design had to settle, and the primary sources

Source for all four: MCP Apps specification SEP-1865, version 2026-01-26,
<https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx>.

1. **How does a tool declare a UI?** A tool carries `_meta.ui.resourceUri` pointing at a `ui://` resource; the host reads it with `resources/read` and the content type is `text/html;profile=mcp-app` (spec sections "Resource Discovery" and "UI Resource Format"). Implemented in `gateway.ts` and `mcp.ts`.
2. **Can a widget return a value to the server without it passing through the model?** The spec does not settle this. It says `structuredContent` is not added to model context and `content` is the text representation for model context, but it does not say whether the arguments or results of an app-initiated `tools/call` are shown to the model, and all View-to-host traffic is auditable by the host. **So this design does not use that route for the secret.** The widget tool call carries only the card id and the challenge, both non-secret, and the capability is useless without the verifier, which never leaves the widget.
3. **Can the widget talk to the vault directly?** Yes. `_meta.ui.csp.connectDomains` maps to `connect-src`, and the host must block undeclared domains ("UI Resource Format", "Security Implications / Content Security Policy Enforcement"). The resource declares exactly one connect domain: the vault origin from `ECHO_VAULT_PUBLIC_URL`. With no valid origin it declares none and the card cannot submit.
4. **What does a host without UI support do?** It treats the tool as a plain tool and ignores `_meta.ui`. The text result is unchanged and the Telegram link is sent (delivery `both` or `telegram`). `entry_card_open` has `_meta.ui.visibility: ["app"]`, so a conforming host does not list it to the model.

The widget script is self-contained. It does not load the ext-apps SDK, so there is no third-party script and the CSP can hash the one inline script.

## Threats and handling

| Threat | Handling |
|---|---|
| Secret in tool arguments | No tool has a secret-like parameter (asserted over every tool schema). The value only travels in the redeem POST body. |
| Secret in a tool result | Results carry metadata only. Tested by scanning every MCP response and HTTP body after a save. |
| Secret in logs | The value is registered with the redaction layer after the cap and verifier check, and no code path logs a request body. A test captures stdout and stderr for the whole run and asserts the value is absent. |
| Secret in audit rows | The ledger gets the entry id, fingerprint prefix and channel (`task: "in-chat card"`), never the value. Asserted on ledger rows and on every input handed to the ledger. |
| Secret in URL or browser storage | The value is only in the POST body. The widget uses no URL changes, cookies, `localStorage`, `sessionStorage` or `indexedDB` (asserted by a source scan). The input is cleared before the request is sent. |
| Secret forwarded to the model by the host | The widget never calls `ui/update-model-context` and sends only fixed text in `ui/message` (asserted). |
| Capability leaks to the model | It is only in tool-result `_meta`, never `content` or `structuredContent`, and it is not usable without the verifier. |
| Capability replay | Single use: spent on success or on a non-retryable failure. A second redeem gets `capability_spent` (410). |
| Model or injected page calls redeem | It needs the verifier, which exists only in the widget's memory. A wrong or missing verifier gets the same fixed 403 as a wrong cap. |
| Brute force | Five failed submissions burn the cap (`too_many_attempts`, 429). Bad cap and verifier attempts get one fixed answer and cost the attacker 256 bits of guessing. |
| Wrong card | The cap is bound to its `card_id`; a cap for card A gets 403 on card B. |
| Wrong client | Only the client that requested the card can open it; others get `card_not_found`. |
| Expiry | The cap lives 15 minutes and never beyond the card's own expiry. |
| Two widgets | A re-open replaces the cap row; the older widget's cap stops working. |
| Two channels | The card claim is atomic. Whichever of Telegram and chat arrives first wins, and the other gets 410. |
| XSS from site or reason strings | The page is static HTML. All card text is set with `textContent`. A source scan bans `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and `new Function`, and a test feeds hostile strings and checks that no element is created from them. |
| Script injection into the widget | Meta CSP: `default-src 'none'`, `script-src` and `style-src` by SHA-256 hash, no `unsafe-inline` or `unsafe-eval`, `connect-src` the vault origin only, `base-uri 'none'`, `form-action 'none'`. |
| Clickjacking and synthetic clicks | Save and Cancel act only on `isTrusted` events. |
| Password managers and autofill | The field is `type=password` with `autocomplete=new-password`; a Show toggle is offered. |
| Cross-site POST to redeem | JSON content type and a custom header are required (forcing a CORS preflight), the origin must be allowed, credentials are never sent, and `ECHO_VAULT_CARD_WIDGET_ORIGINS` can narrow the allow-list. |
| Oversize or malformed body | 512 KiB limit; bad JSON is a 400. |
| REST misuse | `entry_card_open` returns 403 `app_only_tool` on the REST route. |
| Host screenshots | Cannot be prevented by any web page. The widget clears the field after saving and shows only the fingerprint and length. |

### Residual risk

A model that has both MCP access and direct HTTP access, on a host that ignores `visibility: ["app"]`, could open a card with its own challenge and redeem a value it chose. That gives it no read access, and it can only store something. Cards still come from a card the owner's client requested, and the open and the entry creation are both written to the ledger.

## Settings

`ECHO_VAULT_CARD_DELIVERY`:

- `both` (default): Telegram link and chat card. Telegram must be configured, as before.
- `chat`: no Telegram message. Telegram need not be configured.
- `telegram`: the chat card refuses to open or redeem (`chat_card_disabled`).

Any other value falls back to `both`. `ECHO_VAULT_CARD_WIDGET_ORIGINS` is an optional comma list of allowed widget origins (`https://*.suffix` is supported, and `null`). Unset allows any https origin and `null`, because hosts serve widgets from varying sandbox origins and the cap plus verifier is what authorises a submit.

## What is not verified

No real MCP Apps host has rendered this card. The widget is tested in a minimal DOM harness, and the protocol side against the specification's message names. Which sandbox origin a given host uses, and whether it passes tool `_meta` to the widget, are unconfirmed. If a host does not, the card says so and points to the Telegram link. Nothing has been deployed.
