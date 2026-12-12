import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildEbayUrl, ebayRequestAllowed } from "./ebay-policy.ts";
describe("ebay policy", () => {
  it("allows exact sell routes", () => {
    assert.equal(ebayRequestAllowed("PUT","/sell/inventory/v1/inventory_item/SKU-1"),true);
    assert.equal(ebayRequestAllowed("POST","/sell/inventory/v1/offer/123/publish"),true);
    assert.equal(ebayRequestAllowed("GET","/buy/browse/v1/item_summary/search?q=x"),true);
    assert.equal(ebayRequestAllowed("GET","/sell/account/v1/fulfillment_policy/123"),true);
    assert.equal(ebayRequestAllowed("GET","/sell/account/v1/program/get_opted_in_programs"),true);
    assert.equal(ebayRequestAllowed("POST","/sell/account/v1/program/opt_in"),true);
    assert.equal(ebayRequestAllowed("POST","/sell/account/v1/program/opt_out"),false);
  });
  it("denies token, absolute, traversal, encoded slash, wrong method", () => {
    for (const [m,p] of [["POST","/identity/v1/oauth2/token"],["GET","https://evil.example/x"],["GET","/sell/inventory/v1/../account"],["GET","/sell/inventory/v1/offer/a%2Fb"],["DELETE","/sell/inventory/v1/location/X"],["POST","/sell/fulfillment/v1/order"]] as const)
      assert.equal(ebayRequestAllowed(m,p),false,`${m} ${p}`);
  });
  it("pins host by environment", () => {
    assert.equal(buildEbayUrl("sandbox","GET","/sell/inventory/v1/offer").hostname,"api.sandbox.ebay.com");
    assert.throws(() => buildEbayUrl("production","GET","/identity/v1/oauth2/token"));
  });
});
