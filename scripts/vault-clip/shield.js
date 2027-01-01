/**
 * ECHO Vault page shield. Run in the provider's page BEFORE the key is made.
 *
 * Anything key-shaped that appears on the page is replaced with dots before it
 * is painted, so a screenshot, a page read or an accessibility snapshot shows no
 * key. The value is kept in this closure only. A button, #echo-vault-copy, puts
 * it on the clipboard, where the Vault helper takes it and wipes it.
 *
 * It returns "shield on". It hides a key from someone who is not looking for it.
 * It is not a wall: a script that the same agent runs in the page could still
 * ask the site for it. It is gone after a page load, so run it again then.
 */
(() => {
  const ID = "echo-vault-copy";
  if (document.getElementById(ID)) return "shield on";
  const KNOWN = /(?:xai-|sk-|gh[pousr]_|github_pat_|hf_|gsk_|[srp]k_|whsec_|AIza|GOCSPX-|xox[a-z]-|glpat-|npm_|pplx-|r8_|dop_v1_|SG\.)[A-Za-z0-9._\-+/=]{12,}/;
  const LONG = /[A-Za-z0-9_\-+/=.]{24,}/g;
  const DOTS = "\u2022".repeat(12);
  let held = null;
  // What was already on the page is hidden, but it is not the new key.
  let started = false;
  const others = new Set();
  let known = null;

  const isKey = (s) => {
    if (KNOWN.test(s)) return true;
    return /[0-9]/.test(s) && /[A-Za-z]/.test(s) && !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(s) && !/^(https?:|\/|www\.)/.test(s);
  };
  // One string with a key prefix wins. Without one, the button shows only when there is exactly one
  // candidate: guessing between two could store the wrong value. The page's own button still works.
  const hold = (s) => {
    if (!started) return;
    if (KNOWN.test(s)) known = s;
    else others.add(s);
    held = known ?? (others.size === 1 ? [...others][0] : null);
    button.hidden = held === null;
  };
  const scrub = (text) => {
    if (!text || text.length < 16 || text.includes("://")) return text;
    return text.replace(KNOWN, (m) => (hold(m), DOTS)).replace(LONG, (m) => (isKey(m) ? (hold(m), DOTS) : m));
  };

  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT"]);
  const ATTRS = ["title", "aria-label", "alt", "placeholder", "data-clipboard-text", "data-value"];
  const field = (el) => {
    const v = el.value;
    if (!v || v.length < 16 || scrub(v) === v) return;
    if (el.tagName === "INPUT") el.type = "password";
    el.style.setProperty("-webkit-text-security", "disc", "important");
    el.setAttribute("aria-hidden", "true");
    if (el.hasAttribute("value")) el.setAttribute("value", DOTS);
    el.value = DOTS;
  };
  const visit = (node) => {
    if (node.nodeType === 3) {
      if (node.parentNode && SKIP.has(node.parentNode.nodeName)) return;
      const clean = scrub(node.nodeValue);
      if (clean !== node.nodeValue) node.nodeValue = clean;
      return;
    }
    if (node.nodeType !== 1 && node.nodeType !== 11) return;
    if (node.id === ID || SKIP.has(node.nodeName)) return;
    if (node.nodeName === "INPUT" || node.nodeName === "TEXTAREA") field(node);
    for (const name of ATTRS) {
      const v = node.getAttribute?.(name);
      if (v && scrub(v) !== v) node.setAttribute(name, DOTS);
    }
    if (node.shadowRoot) watch(node.shadowRoot);
    for (const child of node.childNodes) visit(child);
  };
  const watched = new WeakSet();
  const watch = (root) => {
    if (watched.has(root)) return;
    watched.add(root);
    new MutationObserver((list) => {
      for (const m of list) {
        if (m.type === "childList") m.addedNodes.forEach(visit);
        else visit(m.target);
      }
    }).observe(root, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: [...ATTRS, "value"] });
    for (const child of root.childNodes) visit(child);
  };

  const button = document.createElement("button");
  button.id = ID;
  button.type = "button";
  button.hidden = true;
  button.textContent = "Copy key to Vault";
  button.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:2147483647;padding:12px 16px;background:#0a7d33;color:#fff;border:0;border-radius:8px;font:600 15px system-ui";
  button.addEventListener("click", (event) => {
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
  document.documentElement.append(button);
  // A framework can set a field's value without touching the DOM, so fields are also checked on a timer.
  const sweep = () => document.querySelectorAll("input,textarea").forEach(field);
  setInterval(sweep, 50);
  watch(document);
  sweep();
  started = true;
  return "shield on";
})();
