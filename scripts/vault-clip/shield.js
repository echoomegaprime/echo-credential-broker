/**
 * ECHO Vault page shield. Run in the provider's page BEFORE the key is made.
 *
 * Key-shaped text that appears on the page is replaced with dots as it arrives,
 * so a screenshot, a page read or an accessibility snapshot shows no key. The
 * value is kept in this closure only. A green button, #echo-vault-copy, puts it
 * on the clipboard, where the Vault helper takes it and wipes it.
 *
 * It returns "shield on". It is gone after a page load, so run it again then.
 * It keeps a key out of view; it is not a wall against a script that looks for
 * one. What it does not cover is listed in docs/ops/vault-clip.md.
 */
(() => {
  const ID = "echo-vault-copy";
  if (document.getElementById(ID)) return "shield on";
  const DOTS = "\u2022".repeat(12);
  const PREFIX = "(?:xai-|sk-|gh[pousr]_|github_pat_|hf_|gsk_|[srp]k_(?:live|test)_|whsec_|AIza|GOCSPX-|xox[a-z]-|glpat-|npm_|pplx-|r8_|dop_v1_|SG\\.|re_|\\d{6,12}:[A-Za-z0-9_-]{5})";
  const KNOWN = new RegExp(`^${PREFIX}[A-Za-z0-9._\\-+/=]{12,}$`);
  const INSIDE = new RegExp(`(?<![A-Za-z0-9_-])${PREFIX}[A-Za-z0-9._\\-+/=]{12,}`, "g");
  const TOKEN = /[A-Za-z0-9_\-+/.:=~\u2026]{16,}/g;
  const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

  /** Everything hidden so far, so copies of it in attributes can be found. */
  const hidden = new Set();
  /** What the button may hand over: whole secret keys, and unprefixed strings that appeared after the start. */
  const keys = new Set();
  const others = new Set();
  let started = false;
  let held = null;

  const mixed = (s) => /[0-9]/.test(s) && /[A-Za-z]/.test(s);
  const isKnown = (s) => KNOWN.test(s) && mixed(s);
  const isRandom = (s) =>
    !UUID.test(s) &&
    ((/[0-9]/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s)) || (s.match(/[a-z0-9]{20,}|[A-Z0-9]{16,}/g) ?? []).some(mixed));

  const hold = (s) => {
    if (/\.\.|\u2026/.test(s) || /^pk_/.test(s)) return; // a shortened or a public key is hidden, never handed over
    if (isKnown(s)) keys.add(s);
    else if (started) others.add(s);
    // Two candidates: no guessing. The page's own button may still work.
    held = keys.size === 1 ? [...keys][0] : keys.size === 0 && others.size === 1 ? [...others][0] : null;
    button.hidden = held === null;
  };
  let sweeping = false;
  const hide = (s, offer) => {
    if (!hidden.has(s)) {
      hidden.add(s);
      if (!sweeping) {
        sweeping = true;
        queueMicrotask(() => {
          sweeping = false;
          sweepAttributes();
        });
      }
    }
    if (offer) hold(s);
    return DOTS;
  };
  /** A closing full stop or colon belongs to the sentence, not to the key. */
  const trimmed = (s) => (s.endsWith("..") ? s : s.replace(/[.:]$/, ""));
  const scrubInside = (text) => text.replace(INSIDE, (m) => (mixed(m) ? hide(trimmed(m), true) + m.slice(trimmed(m).length) : m));
  const EDGE = /[\s"'`()[\]{}<>,;]/;
  /**
   * One run of key characters. A key with a known prefix is found wherever it starts in the run. Anything
   * else is handed over only when it clearly stands alone; part of a longer string is hidden, not offered.
   */
  const scrubToken = (token, at, text) => {
    const known = scrubInside(token);
    if (known !== token || token.includes("://")) return known;
    const [, name = "", rest] = /^(-{0,2}[A-Za-z_][\w.-]{0,60}=(?=[^=]))?(.*)$/.exec(token);
    const value = trimmed(rest);
    if (value.length < 16 || !isRandom(value)) return token;
    const before = text[at - 1];
    const after = text[at + token.length];
    // "token:abc" may be a label and a key, or one key. Not sure means not offered.
    const alone = !/^[A-Za-z_-]+:/.test(value) && (before === undefined || EDGE.test(before)) && (after === undefined || EDGE.test(after));
    return name + hide(value, alone) + rest.slice(value.length);
  };
  const scrub = (text) => (text && text.length >= 16 ? text.replace(TOKEN, scrubToken) : text);
  const scrubKnown = (text) => {
    if (!text || text.length < 16) return text;
    let out = scrubInside(text);
    for (const s of hidden) if (out.includes(s)) out = out.split(s).join(DOTS);
    return out;
  };

  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT"]);
  const FIELDS = new Set(["INPUT", "TEXTAREA"]);
  const setter = {
    INPUT: Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value"),
    TEXTAREA: Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value"),
  };
  /** A field that shows a key. Fields the person fills in, hidden form fields and captcha answers are left alone. */
  const field = (el) => {
    const fixed = el.readOnly || el.disabled;
    if (el.type === "hidden" || (el.type === "password" && !fixed) || /captcha|turnstile/i.test(`${el.name} ${el.id}`)) return;
    const value = setter[el.nodeName].get.call(el);
    if (!value || value.length < 16) return;
    const clean = fixed ? scrub(value) : scrubKnown(value);
    if (clean === value) return;
    setter[el.nodeName].set.call(el, clean);
    if (el.getAttribute("value")) el.setAttribute("value", scrubKnown(el.getAttribute("value")));
  };
  const attribute = (el, name) => {
    if (FIELDS.has(el.nodeName) && name === "value") return field(el);
    if (el.nodeName === "OPTION" && name === "value") return; // sent with the form
    if (!(name === "value" || name === "title" || name === "alt" || name === "placeholder" || name.startsWith("data-") || name.startsWith("aria-"))) return;
    const before = el.getAttribute(name);
    const clean = scrubKnown(before);
    if (clean !== before) el.setAttribute(name, clean);
  };
  const visit = (node) => {
    if (node.nodeType === 3) {
      if (SKIP.has(node.parentNode?.nodeName) || node.parentNode === button) return;
      const clean = scrub(node.nodeValue);
      if (clean !== node.nodeValue) node.nodeValue = clean;
      return;
    }
    if (node === button || SKIP.has(node.nodeName)) return;
    if (node.nodeType === 1) {
      if (FIELDS.has(node.nodeName)) field(node);
      for (const name of node.getAttributeNames()) attribute(node, name);
      if (node.shadowRoot) watch(node.shadowRoot);
    }
    for (const child of node.childNodes) visit(child);
  };
  const roots = [];
  const watch = (root) => {
    if (roots.includes(root)) return;
    roots.push(root);
    new MutationObserver((list) => {
      for (const m of list) {
        if (m.type === "attributes") attribute(m.target, m.attributeName);
        else if (m.type === "childList") m.addedNodes.forEach(visit);
        else visit(m.target);
      }
    }).observe(root, { subtree: true, childList: true, characterData: true, attributes: true });
    for (const child of root.childNodes) visit(child);
  };
  const sweepAttributes = () => {
    for (const root of roots) for (const el of root.querySelectorAll("*")) for (const name of el.getAttributeNames()) attribute(el, name);
  };

  const button = document.createElement("button");
  button.id = ID;
  button.type = "button";
  button.hidden = true;
  button.textContent = "Copy key to Vault";
  button.style.cssText =
    "position:fixed;right:16px;bottom:16px;z-index:2147483647;padding:12px 16px;background:#0a7d33;color:#fff;border:0;border-radius:8px;font:600 15px system-ui;pointer-events:auto";
  // A dialog that closes on a click outside must not see this one.
  for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup", "focusin"]) button.addEventListener(type, (e) => e.stopPropagation());
  button.addEventListener("click", (event) => {
    event.stopPropagation();
    if (!event.isTrusted || held === null) return;
    const give = (e) => {
      e.stopImmediatePropagation();
      e.preventDefault();
      e.clipboardData.setData("text/plain", held);
    };
    window.addEventListener("copy", give, { capture: true, once: true });
    const done = document.execCommand("copy");
    window.removeEventListener("copy", give, { capture: true });
    button.textContent = done ? "Copied" : "Copy failed";
  });
  /** Only what is inside an open modal dialog can be clicked. */
  const place = () => {
    const parent = [...document.querySelectorAll("dialog:modal")].at(-1) ?? document.documentElement;
    if (button.parentNode !== parent) parent.append(button);
  };

  // A script that sets a field's value changes nothing an observer can see, and a shadow root can be added late.
  for (const [nodeName, type] of [["INPUT", HTMLInputElement], ["TEXTAREA", HTMLTextAreaElement]]) {
    const own = setter[nodeName];
    Object.defineProperty(type.prototype, "value", {
      ...own,
      set(value) {
        own.set.call(this, value);
        // After the running script, so a Copy button that selects a temporary field still copies the key,
        // and before the browser paints.
        queueMicrotask(() => field(this));
      },
    });
  }
  const attach = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function attachShadow(init) {
    const root = attach.call(this, init);
    watch(root);
    return root;
  };

  place();
  watch(document);
  started = true;
  setInterval(() => {
    place();
    for (const root of roots) root.querySelectorAll("input,textarea").forEach(field);
  }, 100);
  return "shield on";
})();
