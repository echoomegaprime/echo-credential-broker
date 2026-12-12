/** One parser for the gateway and the HTTP client. Refuse non-canonical
 * inputs before URL parsing, then check what will actually go on the wire. */
export type EbayEnvironment = "sandbox" | "production";
export const EBAY_HOSTS = Object.freeze({
  sandbox: "api.sandbox.ebay.com",
  production: "api.ebay.com",
});
export const EBAY_SELL_SCOPES = [
  "https://api.ebay.com/oauth/api_scope/sell.inventory",
  "https://api.ebay.com/oauth/api_scope/sell.account",
  "https://api.ebay.com/oauth/api_scope/commerce.identity.readonly",
] as const;

const page = { limit: /^[1-9]\d{0,2}$/, offset: /^\d{1,6}$/ };
const market = { marketplace_id: /^EBAY_US$/ };
const search = { q: /^[\p{L}\p{N} .,'&()+:_-]{1,100}$/u };
const sku = /^[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}$/;
const routes: ReadonlyArray<[string, RegExp, Record<string, RegExp>]> = [
  ["GET", /^\/sell\/inventory\/v1\/inventory_item$/, page],
  ["GET", /^\/sell\/inventory\/v1\/location$/, page],
  [
    "GET",
    /^\/sell\/inventory\/v1\/offer$/,
    { ...page, ...market, sku, format: /^(FIXED_PRICE|AUCTION)$/ },
  ],
  [
    "GET",
    /^\/sell\/inventory\/v1\/(inventory_item|offer|location)\/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}$/,
    {},
  ],
  ["GET", /^\/sell\/account\/v1\/(fulfillment|payment|return)_policy$/, market],
  ["GET", /^\/sell\/account\/v1\/(fulfillment|payment|return)_policy\/[0-9]{1,32}$/, {}],
  ["GET", /^\/sell\/account\/v1\/program\/get_opted_in_programs$/, {}],
  [
    "GET",
    /^\/buy\/browse\/v1\/item_summary\/search$/,
    { ...page, ...search, category_ids: /^\d{1,12}$/ },
  ],
  ["GET", /^\/commerce\/taxonomy\/v1\/get_default_category_tree_id$/, market],
  ["GET", /^\/commerce\/taxonomy\/v1\/category_tree\/\d{1,12}$/, {}],
  ["GET", /^\/commerce\/taxonomy\/v1\/category_tree\/\d{1,12}\/get_category_suggestions$/, search],
  [
    "GET",
    /^\/commerce\/taxonomy\/v1\/category_tree\/\d{1,12}\/(get_item_aspects_for_category|get_category_subtree)$/,
    { category_id: /^\d{1,12}$/ },
  ],
  // Only a local, single-offer preview is supported for writes. No publication route.
  ["POST", /^\/sell\/inventory\/v1\/offer$/, {}],
];

function denied(): never {
  throw Object.assign(new Error("ebay_route_not_allowed"), { code: "ebay_route_not_allowed" });
}

export function buildEbayUrl(env: EbayEnvironment, method: string, resource: string): URL {
  if (
    (env !== "sandbox" && env !== "production") ||
    typeof resource !== "string" ||
    !/^(GET|POST)$/i.test(method) ||
    resource.length > 2048 ||
    /[^\x21-\x7e]|[#\\]/.test(resource)
  )
    denied();
  const [path, query, extra] = resource.split("?");
  if (
    extra !== undefined ||
    query === "" ||
    path.includes("%") ||
    !path.startsWith("/") ||
    path.startsWith("//")
  )
    denied();
  const route = routes.find(
    ([verb, pattern]) => verb === method.toUpperCase() && pattern.test(path),
  );
  if (!route) denied();
  const origin = "https://" + EBAY_HOSTS[env];
  const url = new URL(resource, origin);
  if (
    url.origin !== origin ||
    url.username ||
    url.password ||
    url.hash ||
    url.pathname !== path ||
    !route[1].test(url.pathname) ||
    url.search !== (query ? "?" + query : "")
  )
    denied();
  const seen = new Set<string>();
  for (const pair of query?.split("&") ?? []) {
    const [key, raw, rest] = pair.split("=");
    if (!raw || rest !== undefined || seen.has(key) || !Object.hasOwn(route[2], key)) denied();
    seen.add(key);
    let value: string;
    try {
      value = decodeURIComponent(raw.replace(/\+/g, " "));
    } catch {
      denied();
    }
    if (
      !value.trim() ||
      /[\p{Cc}%]/u.test(value) ||
      !route[2][key].test(value) ||
      url.searchParams.get(key) !== value
    )
      denied();
  }
  return url;
}

export function ebayRequestAllowed(method: string, resource: string): boolean {
  try {
    buildEbayUrl("sandbox", method, resource);
    return true;
  } catch {
    return false;
  }
}
