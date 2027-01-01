/**
 * What a copied key looks like. Used to take a key and leave everything else
 * on the clipboard alone. Pure; nothing here logs or returns the text.
 */
const PREFIXES = [
  ["x.ai", /^xai-[A-Za-z0-9_-]{20,}$/],
  ["anthropic.com", /^sk-ant-[A-Za-z0-9_-]{20,}$/],
  ["openrouter.ai", /^sk-or-[A-Za-z0-9_-]{20,}$/],
  ["openai.com", /^sk-(?!ant-|or-)[A-Za-z0-9_-]{20,}$/],
  ["github.com", /^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$/],
  ["huggingface.co", /^hf_[A-Za-z0-9]{20,}$/],
  ["groq.com", /^gsk_[A-Za-z0-9]{20,}$/],
  ["stripe.com", /^(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9+/=]{20,})$/],
];
/** Services that issue only the forms above. The others here also issue keys with no prefix we can rely on. */
const STRICT = new Set(["x.ai", "anthropic.com", "openrouter.ai", "github.com", "huggingface.co", "groq.com", "stripe.com"]);

/** null when the text can be a key for that site, otherwise a short reason. */
export function notAKey(text, site) {
  if (typeof text !== "string" || text.length < 16 || text.length > 4096) return "not_a_key";
  if (!/^[\x21-\x7e]+$/.test(text)) return "not_a_key";
  const known = PREFIXES.find(([, re]) => re.test(text));
  if (known) return known[0] === site ? null : "key_of_another_service";
  if (STRICT.has(site)) return "not_a_key";
  if (/:\/\/|^[A-Za-z]:\\|^[\\/]|^[^@]+@[^@]+\.[a-z]+$/i.test(text)) return "not_a_key";
  if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(text) && site !== "heroku.com") return "looks_like_an_id";
  return /[0-9]/.test(text) && /[A-Za-z]/.test(text) ? null : "not_a_key";
}
