import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { PGlite } from "@electric-sql/pglite";
import type { Sql } from "../../db.ts";
import { SqlEbayStateStore, type EbayStateRecord } from "./ebay.ts";

describe("eBay state SQL (in-memory PGlite)", () => {
  const pg = new PGlite();
  const dir = new URL("../../../../migrations/", import.meta.url);
  const name = "0015_vault_ebay_oauth_state.sql";
  const migration = readFileSync(new URL(name, dir), "utf8");
  const sql = {
    query: async (text: string, params?: unknown[]) => (await pg.query(text, params)).rows,
  } as Sql;
  const store = new SqlEbayStateStore(async () => sql);
  const rec: EbayStateRecord = {
    client_id: "test",
    environment: "sandbox",
    state_hash: "b".repeat(64),
    binding_hash: "c".repeat(64),
    created_at: 10,
    expires_at: 20,
  };
  before(async () => {
    await pg.exec(migration);
  });
  after(async () => {
    await pg.close();
  });
  it("has unique numbers and a repeatable migration preserving existing states", async () => {
    const files = readdirSync(dir).filter((f) => f.endsWith(".sql"));
    assert.equal(new Set(files.map((f) => f.split("_")[0])).size, files.length);
    const item = { ...rec, state_hash: "a".repeat(64) };
    await store.create(item);
    await pg.exec(migration);
    assert.deepEqual(await store.consume(item.state_hash, 15), item);
  });
  it("one concurrent consume wins, replay fails", async () => {
    await store.create(rec);
    const other = new SqlEbayStateStore(async () => sql);
    const results = await Promise.all([
      store.consume(rec.state_hash, 12),
      other.consume(rec.state_hash, 12),
    ]);
    assert.deepEqual(results.filter(Boolean), [rec]);
    assert.equal(await store.consume(rec.state_hash, 13), null);
  });
  it("refuses early, expired and unknown states", async () => {
    const item = { ...rec, state_hash: "d".repeat(64) };
    await store.create(item);
    for (const t of [9, 20, 21]) assert.equal(await store.consume(item.state_hash, t), null);
    assert.equal(await store.consume("e".repeat(64), 12), null);
  });
  it("checks hash, environment, client, expiry and consumption constraints", async () => {
    for (const delta of [
      { state_hash: "invalid" },
      { binding_hash: "invalid" },
      { environment: "other" },
      { client_id: "" },
      { client_id: "x".repeat(201) },
      { expires_at: 10 },
      { expires_at: 600011 },
      { created_at: -1 },
    ]) {
      await assert.rejects(
        store.create({ ...rec, state_hash: "f".repeat(64), ...delta } as EbayStateRecord),
        { code: "23514" },
      );
    }
    await assert.rejects(pg.query("update vault_ebay_oauth_state set consumed_at=expires_at"), {
      code: "23514",
    });
  });
  it("enforces a shared budget across workers and resets next minute", async () => {
    const other = new SqlEbayStateStore(async () => sql);
    for (let i = 0; i < 60; i++) assert.equal(await store.admitCallback(100), true);
    assert.equal(await other.admitCallback(200), false);
    assert.equal(await other.admitCallback(60_000), true);
  });
});
