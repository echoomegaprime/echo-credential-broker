/** eBay provider policy — PURE route allowlist, consumed by v2/ebay.ts.
 * Fail-closed: exact method+path pairs only, host pinned by environment.
 * The generic one-secret-as-Bearer proxy can never reach eBay
 * (PROVIDER_POLICIES.ebay.methods is empty); the dedicated module mints
 * OAuth tokens server-side. The token endpoint is NOT in this allowlist —
 * only v2/ebay.ts itself may call it, never a caller-supplied path.
 * No credential value is accepted or returned by this module. */
import { normalizeResourcePath } from "./policy.ts";
export type EbayEnvironment = "sandbox" | "production";
export const EBAY_HOSTS: Record<EbayEnvironment,string> = { sandbox:"api.sandbox.ebay.com", production:"api.ebay.com" };
export const EBAY_SELL_SCOPES = ["https://api.ebay.com/oauth/api_scope/sell.inventory","https://api.ebay.com/oauth/api_scope/sell.account","https://api.ebay.com/oauth/api_scope/sell.fulfillment"] as const;
const ID = "[A-Za-z0-9._~%-]{1,128}";
const ROUTES: ReadonlyArray<readonly [string,RegExp]> = [
 ["GET", new RegExp(`^/sell/inventory/v1/(inventory_item|offer|location)(/${ID})?$`)],
 ["PUT", new RegExp(`^/sell/inventory/v1/inventory_item/${ID}$`)],
 ["POST", /^\/sell\/inventory\/v1\/(offer|bulk_create_or_replace_inventory_item)$/],
 ["PUT", new RegExp(`^/sell/inventory/v1/offer/${ID}$`)],
 ["DELETE", new RegExp(`^/sell/inventory/v1/offer/${ID}$`)],
 ["POST", new RegExp(`^/sell/inventory/v1/offer/${ID}/(publish|withdraw)$`)],
 ["POST", new RegExp(`^/sell/inventory/v1/location/${ID}$`)],
 ["GET", new RegExp(`^/sell/account/v1/(fulfillment|payment|return)_policy(/${ID})?$`)],
 ["POST", /^\/sell\/account\/v1\/(fulfillment|payment|return)_policy$/],
 ["GET", /^\/sell\/account\/v1\/program\/get_opted_in_programs$/],
 ["POST", /^\/sell\/account\/v1\/program\/opt_in$/],
 ["GET", /^\/sell\/fulfillment\/v1\/order$/],
 ["GET", /^\/buy\/browse\/v1\/item_summary\/search$/],
 ["GET", /^\/commerce\/taxonomy\/v1\//],
];
export function ebayRequestAllowed(method:string, resource:string): boolean {
  let path:string; try { path = normalizeResourcePath(resource); } catch { return false; }
  path = path.split("?")[0];
  if (path.includes("%2f") || path.includes("%2F") || path.includes("%5c") || path.includes("%5C")) return false;
  return ROUTES.some(([m,re]) => m===method.toUpperCase() && re.test(path));
}
export function buildEbayUrl(env:EbayEnvironment, method:string, resource:string): URL {
  if (!ebayRequestAllowed(method,resource)) throw Object.assign(new Error("ebay_route_not_allowed"),{code:"ebay_route_not_allowed"});
  return new URL(`https://${EBAY_HOSTS[env]}${normalizeResourcePath(resource)}`);
}
