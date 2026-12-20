import assert from "node:assert/strict";
import { test } from "node:test";
import { VAULT_CONSUME_CAP } from "./sdk-cap.ts";
import { FORBIDDEN_TOOLS } from "../types.ts";

test("the consumption cap is defined in the gate catalog's record shape", () => {
  assert.equal(VAULT_CONSUME_CAP.id, "echo.vault.consume");
  assert.equal(VAULT_CONSUME_CAP.capability_id, "echo.vault.consume");
  for (const field of ["description", "handler_kind", "target_node", "required_scope", "danger_tier", "rate_cost", "is_builtin"] as const) {
    assert.ok(VAULT_CONSUME_CAP[field] !== undefined, `missing ${field}`);
  }
  assert.equal(VAULT_CONSUME_CAP.handler_kind, "router");
  assert.equal(VAULT_CONSUME_CAP.target_node, "forge");
});

test("the cap routes only to broker-injected use tools — never a reveal-shaped tool", () => {
  for (const tool of VAULT_CONSUME_CAP.broker.tools) {
    assert.ok(!(FORBIDDEN_TOOLS as readonly string[]).includes(tool), tool);
    assert.ok(!/reveal|export|get_secret|read_credential/.test(tool), tool);
  }
});
