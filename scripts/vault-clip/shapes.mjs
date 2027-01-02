/**
 * What a copied key looks like. Used to take a key and leave everything else
 * on the clipboard alone. Pure; nothing here logs or returns the text.
 */
/** [service, form, only this service uses it] */
const FORMS = [
  ["x.ai", /^xai-[A-Za-z0-9_-]{20,}$/, true],
  ["anthropic.com", /^sk-ant-[A-Za-z0-9_-]{20,}$/, true],
  ["openrouter.ai", /^sk-or-[A-Za-z0-9_-]{20,}$/, true],
  ["openai.com", /^sk-(?!ant-|or-)[A-Za-z0-9_-]{20,}$/, false],
  ["github.com", /^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$/, true],
  ["huggingface.co", /^hf_[A-Za-z0-9]{20,}$/, true],
  ["groq.com", /^gsk_[A-Za-z0-9]{20,}$/, true],
  ["stripe.com", /^(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9+/=]{20,})$/, false],
];
/** Services that issue only the forms above. */
const STRICT = ["x.ai", "anthropic.com", "openrouter.ai", "github.com", "huggingface.co", "groq.com", "stripe.com"];
const of = (site, service) => site === service || site.endsWith(`.${service}`);

/** True for text in one of the known forms, whatever the service. Names must never be. */
export const hasKeyForm = (text) => FORMS.some(([, form]) => form.test(text));

/** null when the text can be a key for that site, otherwise a short reason. */
export function notAKey(text, site) {
  if (typeof text !== "string" || text.length < 16 || text.length > 4096) return "not_a_key";
  if (!/^[\x21-\x7e]+$/.test(text) || text.includes("...")) return "not_a_key";
  const matches = FORMS.filter(([, form]) => form.test(text));
  if (matches.some(([service]) => of(site, service))) return null;
  if (matches.some(([, , unique]) => unique)) return "key_of_another_service";
  if (STRICT.some((service) => of(site, service))) return "not_a_key";
  if (/:\/\/|^[A-Za-z]:\\|^[\\/]|^[^@]+@[^@]+\.[a-z]+$/i.test(text) || /^[A-Za-z_][A-Za-z0-9_]*=./.test(text) || /[.,;:]$/.test(text)) return "not_a_key";
  if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(text)) return "looks_like_an_id";
  return /[0-9]/.test(text) && /[A-Za-z]/.test(text) ? null : "not_a_key";
}
