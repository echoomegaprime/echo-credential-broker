import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildEbayUrl, ebayRequestAllowed } from "./ebay-policy.ts";

describe("eBay URL policy", () => {
  it("pins both origins and round trips each approved resource", () => {
    for (const resource of [
      "/sell/inventory/v1/offer?limit=5",
      "/sell/account/v1/fulfillment_policy/123",
      "/sell/account/v1/program/get_opted_in_programs",
      "/buy/browse/v1/item_summary/search?q=comic+book",
      "/commerce/taxonomy/v1/category_tree/0/get_category_suggestions?q=hero",
      "/commerce/taxonomy/v1/get_default_category_tree_id?marketplace_id=EBAY_US",
    ]) {
      for (const env of ["sandbox", "production"] as const) {
        const origin = env === "sandbox" ? "https://api.sandbox.ebay.com" : "https://api.ebay.com";
        assert.equal(buildEbayUrl(env, "GET", resource).href, origin + resource);
      }
    }
  });
  it("rejects unexpected taxonomy suffixes, non-canonical segments and controls", () => {
    const base = "/commerce/taxonomy/v1/category_tree/0";
    for (const path of [
      base + "/extra",
      base + "/..",
      base + "/.",
      base + "/%2e",
      base + "/%252e",
      "/sell/inventory/v1/offer/a%2Fb",
      "/sell/inventory/v1/offer/..",
      "https://example.invalid/",
      "//example.invalid/",
      "/identity/v1/oauth2/token",
      ...["\t", "\r", "\n", "\0", "\\", "#"].map((c) => base + c),
      ...["\t", "\r", "\n"].map((c) => base.replace("taxonomy", "tax" + c + "onomy")),
    ]) {
      assert.equal(ebayRequestAllowed("GET", path), false);
      assert.throws(() => buildEbayUrl("production", "GET", path));
    }
  });
  it("rejects ambiguous, mis-scoped, duplicate or double-encoded queries", () => {
    for (const q of [
      "q=a&q=b",
      "q=%250A",
      "q=%00",
      "q=%ZZ",
      "q=x#y",
      "limit=0",
      "other=x",
      "q=x&&limit=2",
      "q=%252f",
      "q=a?b",
      "q=x&constructor=x",
    ])
      assert.equal(ebayRequestAllowed("GET", "/buy/browse/v1/item_summary/search?" + q), false);
    assert.equal(ebayRequestAllowed("GET", "/sell/inventory/v1/offer?q=a"), false);
  });
  it("excludes orders, bulk changes, publication and account changes", () => {
    for (const path of [
      "/sell/fulfillment/v1/order",
      "/sell/inventory/v1/bulk_create_or_replace_inventory_item",
      "/sell/inventory/v1/offer/123/publish",
      "/sell/account/v1/program/opt_in",
      "/sell/inventory/v1/offer?limit=1",
    ])
      for (const method of ["POST", "PUT", "DELETE"])
        assert.equal(ebayRequestAllowed(method, path), false);
    assert.equal(ebayRequestAllowed("GET", "/sell/fulfillment/v1/order"), false);
    assert.equal(ebayRequestAllowed("POST", "/sell/inventory/v1/offer"), true);
  });
});
