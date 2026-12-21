/**
 * Vault 4.0 ESH identity / envelope / capped-grant store: one behavioural
 * suite against the memory store and against the SQL store on PGlite with
 * the real migrations/0015 file, plus the SQL constraints on their own.
 * Synthetic identities and signatures only; no network, no secret values.
 *
 * The synthetic verifiers accept exactly one synthetic assertion id and a
 * signature derived from the grant id, and a flag can turn either one off
 * mid-test. They exist to prove the store consults its injected verifiers —
 * production must inject the real ESH and WebAuthn verifiers instead.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, describe, it } from "node:test";
import { Denied, type EshGrant, type OwnerAssertion } from "./vault4-policy.ts";
import {
  MemoryVault4Store,
  SqlVault4Store,
  type Vault4Store,
  type Vault4Verifiers,
} from "./vault4-store.ts";

const NOW = Date.UTC(2026, 11, 14, 10, 0, 0);
const ENTRY = `ve_${"1".repeat(32)}`;
const OTHER_ENTRY = `ve_${"2".repeat(32)}`;

const owner = (o: Partial<OwnerAssertion> = {}): OwnerAssertion => ({
  subject: "owner:0123456789ab",
  method: "webauthn",
  authenticatedAtMs: NOW - 1_000,
  assertionId: "synthetic-owner-assertion",
  ...o,
});
const grant = (o: Partial<EshGrant> = {}): EshGrant => {
  const g: EshGrant = {
    grantId: "grant-1",
    seatId: "seat-a",
    oauthClientId: "oc_client_a",
    sessionId: "session-a",
    actions: ["entry.use", "metadata.read"],
    tier: "T2",
    issuedAtMs: NOW - 60_000,
    expiresAtMs: NOW + 3_600_000,
    maxUses: 10,
    uses: 0,
    entryIds: [ENTRY],
    signature: "",
    ...o,
  };
  if (!o.signature) g.signature = `synthetic-sig-${g.grantId}`;
  return g;
};

interface Flags {
  owner: boolean;
  esh: boolean;
}
interface Fixture {
  store: Vault4Store;
  flags: Flags;
}
type Make = (opts?: { verifiers?: Vault4Verifiers }) => Promise<Fixture>;

function defaultVerifiers(flags: Flags): Vault4Verifiers {
  return {
    verifyOwner: (a) => flags.owner && a.assertionId === "synthetic-owner-assertion",
    verifyEshGrant: (g) => flags.esh && g.signature === `synthetic-sig-${g.grantId}`,
  };
}

async function seed(store: Vault4Store, g: EshGrant = grant()): Promise<void> {
  await store.createSeatIdentity(
    owner(),
    { seatId: "seat-a", oauthClientId: "oc_client_a", vouched: true },
    NOW,
  );
  await store.putEnvelope(
    owner(),
    {
      seatId: "seat-a",
      oauthClientId: "oc_client_a",
      actions: ["metadata.read", "counts.read", "card.request", "entry.use"],
      maxTier: "T2",
      entryIds: null,
    },
    NOW,
  );
  await store.registerVerifiedGrant(g, NOW);
}

const spend = (store: Vault4Store, o: object = {}) =>
  store.authorizeAndSpend({
    oauthClientId: "oc_client_a",
    grantId: "grant-1",
    action: "entry.use",
    requiredTier: "T1",
    sessionId: "session-a",
    nowMs: NOW,
    entryId: ENTRY,
    ...o,
  });

function runSuite(name: string, make: Make): void {
  describe(`vault4 store — ${name}`, () => {
    it("owner seeds identity and envelope; a verified grant spends inside it", async () => {
      const { store } = await make();
      await seed(store);
      assert.equal((await store.getSeatByClient("oc_client_a"))?.seatId, "seat-a");
      assert.equal((await store.getSeat("seat-a"))?.createdBy, "owner:0123456789ab");
      const envelope = await store.getEnvelope("seat-a");
      assert.equal(envelope?.oauthClientId, "oc_client_a");
      assert.equal(envelope?.entryIds, null);
      assert.deepEqual((await store.listGrants("seat-a", "session-a")).map((g) => g.grantId), [
        "grant-1",
      ]);
      assert.deepEqual(await spend(store), {
        grantId: "grant-1",
        seatId: "seat-a",
        oauthClientId: "oc_client_a",
        action: "entry.use",
        uses: 1,
        maxUses: 10,
      });
      assert.equal((await store.getGrant("grant-1"))?.uses, 1);
    });

    it("a first enrollment grant bootstraps its seat on both backends", async () => {
      const { store } = await make();
      // No seat exists yet: the trusted enrollment grant itself is the
      // vouch. Registration must create the seat AND its bootstrap
      // envelope, which spans service.enrollment - on the SQL backend
      // that insert is what migration 0017 unblocks (0015's CHECK
      // refused the action, so the bootstrap could never land there).
      const rec = await store.registerVerifiedGrant(
        grant({
          grantId: "g-enroll",
          seatId: "seat-b",
          oauthClientId: "oc_client_b",
          actions: ["service.enrollment"],
          entryIds: null,
          tier: "T3",
          maxUses: 5,
        }),
        NOW,
      );
      assert.equal(rec.grantId, "g-enroll");
      const envelope = await store.getEnvelope("seat-b");
      assert.ok(envelope?.actions.includes("service.enrollment"));
      const spent = await store.authorizeAndSpend({
        oauthClientId: "oc_client_b",
        grantId: "g-enroll",
        action: "service.enrollment",
        requiredTier: "T1",
        sessionId: "session-a",
        nowMs: NOW,
      });
      assert.equal(spent.uses, 1);
    });

    it("a grant below the tier the call requires is refused and spends nothing", async () => {
      const { store } = await make();
      await seed(store); // T2 grant inside a T2 envelope
      // The call requires T3 (e.g. entry_inject / entry_transfer): the T2
      // grant is inside its envelope yet must not authorize it.
      await assert.rejects(spend(store, { requiredTier: "T3" }), Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 0);
      // An unknown required tier fails closed too.
      await assert.rejects(spend(store, { requiredTier: "T9" }), Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 0);
      // At exactly the required tier the same grant spends normally.
      const spent = await spend(store, { requiredTier: "T2" });
      assert.equal(spent.uses, 1);
      assert.equal((await store.getGrant("grant-1"))?.uses, 1);
    });

    it("a shared OAuth client and a duplicate seat are both rejected", async () => {
      const { store } = await make();
      await seed(store);
      await assert.rejects(
        store.createSeatIdentity(
          owner(),
          { seatId: "seat-b", oauthClientId: "oc_client_a", vouched: true },
          NOW,
        ),
        Denied,
      );
      await assert.rejects(
        store.createSeatIdentity(
          owner(),
          { seatId: "seat-a", oauthClientId: "oc_client_b", vouched: true },
          NOW,
        ),
        Denied,
      );
      assert.equal(await store.getSeat("seat-b"), null);
    });

    it("an envelope can never contain an admin action", async () => {
      const { store } = await make();
      await seed(store);
      for (const action of ["scope.admin", "policy.admin", "client.admin", "envelope.widen"]) {
        await assert.rejects(
          store.putEnvelope(
            owner(),
            {
              seatId: "seat-a",
              oauthClientId: "oc_client_a",
              actions: ["entry.use", action],
              maxTier: "T2",
              entryIds: null,
            },
            NOW,
          ),
          Denied,
        );
      }
      // The refused writes left the owner's envelope as it was.
      assert.deepEqual((await store.getEnvelope("seat-a"))?.actions, [
        "metadata.read",
        "counts.read",
        "card.request",
        "entry.use",
      ]);
      // And no grant makes an admin action agent-authorizable either.
      await assert.rejects(spend(store, { action: "scope.admin" }), Denied);
    });

    it("stale, absent or non-WebAuthn owner auth is denied for every admin mutation", async () => {
      const { store } = await make();
      await seed(store);
      const stale = owner({ authenticatedAtMs: NOW - 5 * 60_000 - 1 });
      for (const bad of [stale, null, owner({ method: "header" })]) {
        await assert.rejects(
          store.createSeatIdentity(
            bad,
            { seatId: "seat-b", oauthClientId: "oc_client_b", vouched: true },
            NOW,
          ),
          Denied,
        );
        await assert.rejects(store.setSeatVouched(bad, "seat-a", false, NOW), Denied);
        await assert.rejects(store.revokeSeatIdentity(bad, "seat-a", NOW), Denied);
        await assert.rejects(
          store.putEnvelope(
            bad,
            {
              seatId: "seat-a",
              oauthClientId: "oc_client_a",
              actions: ["entry.use"],
              maxTier: "T0",
              entryIds: null,
            },
            NOW,
          ),
          Denied,
        );
        await assert.rejects(store.revokeEshGrant(bad, "grant-1", NOW), Denied);
      }
      assert.equal((await store.getGrant("grant-1"))?.revokedAtMs, null);
    });

    it("no configured verifier fails closed; a false or throwing one too", async () => {
      const bare = (await make({ verifiers: {} })).store;
      await assert.rejects(
        bare.createSeatIdentity(
          owner(),
          { seatId: "seat-a", oauthClientId: "oc_client_a", vouched: true },
          NOW,
        ),
        Denied,
      );
      await assert.rejects(bare.registerVerifiedGrant(grant(), NOW), Denied);
      await assert.rejects(spend(bare), Denied);

      const { store, flags } = await make();
      await seed(store);
      flags.esh = false; // signature no longer verifies
      await assert.rejects(spend(store), Denied);
      await assert.rejects(store.registerVerifiedGrant(grant({ grantId: "grant-2" }), NOW), Denied);
      flags.esh = true;
      flags.owner = false;
      await assert.rejects(store.revokeEshGrant(owner(), "grant-1", NOW), Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 0);

      const throwing = (
        await make({
          verifiers: {
            verifyOwner: () => {
              throw new Error("synthetic verifier outage");
            },
            verifyEshGrant: () => {
              throw new Error("synthetic verifier outage");
            },
          },
        })
      ).store;
      await assert.rejects(
        throwing.createSeatIdentity(
          owner(),
          { seatId: "seat-a", oauthClientId: "oc_client_a", vouched: true },
          NOW,
        ),
        Denied,
      );
    });

    it("parallel spends cannot exceed the cap", async () => {
      const { store } = await make();
      await seed(store, grant({ maxUses: 3 }));
      const results = await Promise.allSettled(Array.from({ length: 12 }, () => spend(store)));
      const ok = results.filter((r) => r.status === "fulfilled");
      assert.equal(ok.length, 3);
      assert.deepEqual(
        ok.map((r) => (r as PromiseFulfilledResult<{ uses: number }>).value.uses).sort(),
        [1, 2, 3],
      );
      for (const r of results)
        if (r.status === "rejected") assert.ok(r.reason instanceof Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 3);
    });

    it("revoked, expired and exhausted grants are denied", async () => {
      const { store } = await make();
      await seed(store, grant({ maxUses: 1 }));
      await spend(store);
      await assert.rejects(spend(store), Denied); // exhausted

      await store.registerVerifiedGrant(grant({ grantId: "grant-2" }), NOW);
      assert.equal(await store.revokeEshGrant(owner(), "grant-2", NOW), true);
      await assert.rejects(spend(store, { grantId: "grant-2" }), Denied); // revoked

      await store.registerVerifiedGrant(grant({ grantId: "grant-3" }), NOW);
      await assert.rejects(
        spend(store, { grantId: "grant-3", nowMs: NOW + 3_600_000 }),
        Denied,
      ); // expiry instant is already out
      await assert.rejects(
        spend(store, { grantId: "grant-3", nowMs: NOW - 120_000 }),
        Denied,
      ); // before issuance
    });

    it("an armored SSHSIG signature registers; control-char and over-long signatures do not", async () => {
      const ARMORED =
        "-----BEGIN SSH SIGNATURE-----\n" +
        "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" +
        "-----END SSH SIGNATURE-----";
      const { store } = await make({
        verifiers: {
          verifyOwner: (a) => a.assertionId === "synthetic-owner-assertion",
          verifyEshGrant: (g) =>
            g.signature === ARMORED || g.signature === `synthetic-sig-${g.grantId}`,
        },
      });
      await seed(store);
      // The armored form (spaces + newlines) must pass the shape check and
      // reach the verifier: registration succeeds. (Regression: the text-id
      // shape check rejected every genuine SSHSIG grant at registration.)
      const rec = await store.registerVerifiedGrant(
        grant({ grantId: "g-armored", signature: ARMORED }),
        NOW,
      );
      assert.equal(rec.grantId, "g-armored");
      // Control characters and over-long signatures are still shape-rejected.
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-nul", signature: "sig\u0000bad" }), NOW),
        Denied,
      );
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-long", signature: "x".repeat(8193) }), NOW),
        Denied,
      );
    });

    it("re-registering a grant never resets its cap; bad grants never land", async () => {
      const { store } = await make();
      await seed(store, grant({ maxUses: 1 }));
      await spend(store);
      await assert.rejects(store.registerVerifiedGrant(grant({ maxUses: 1 }), NOW), Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 1);
      await assert.rejects(spend(store), Denied);

      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-sig", signature: "synthetic-wrong" }), NOW),
        Denied,
      );
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-ttl", expiresAtMs: NOW + 8 * 86_400_000 }), NOW),
        Denied,
      );
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-cap", maxUses: 11 }), NOW),
        Denied,
      );
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-admin", actions: ["scope.admin"] }), NOW),
        Denied,
      );
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-spent", uses: 1 }), NOW),
        Denied,
      );
      await assert.rejects(
        store.registerVerifiedGrant(grant({ grantId: "g-who", oauthClientId: "oc_other" }), NOW),
        Denied,
      );
      assert.deepEqual((await store.listGrants("seat-a")).map((g) => g.grantId), ["grant-1"]);
    });

    it("identity, session, entry and envelope bounds are enforced on spend", async () => {
      const { store } = await make();
      await seed(store);
      await assert.rejects(spend(store, { oauthClientId: "oc_unknown" }), Denied);
      await assert.rejects(spend(store, { sessionId: "session-b" }), Denied);
      await assert.rejects(spend(store, { entryId: OTHER_ENTRY }), Denied);
      await assert.rejects(spend(store, { action: "card.request", entryId: null }), Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 0);

      // The owner narrows the envelope; the same grant stops spending at once.
      await store.putEnvelope(
        owner(),
        {
          seatId: "seat-a",
          oauthClientId: "oc_client_a",
          actions: ["metadata.read"],
          maxTier: "T2",
          entryIds: null,
        },
        NOW,
      );
      await assert.rejects(spend(store), Denied);
    });

    it("an unvouched or revoked seat cannot spend", async () => {
      const { store } = await make();
      await seed(store);
      assert.equal(await store.setSeatVouched(owner(), "seat-a", false, NOW), true);
      await assert.rejects(spend(store), Denied);
      assert.equal(await store.setSeatVouched(owner(), "seat-a", true, NOW), true);
      await spend(store);
      assert.equal(await store.revokeSeatIdentity(owner(), "seat-a", NOW), true);
      await assert.rejects(spend(store), Denied);
      assert.equal((await store.getGrant("grant-1"))?.uses, 1);
    });
  });
}

runSuite("memory store", async (opts) => {
  const flags: Flags = { owner: true, esh: true };
  return { store: new MemoryVault4Store(opts?.verifiers ?? defaultVerifiers(flags)), flags };
});

// The SQL store against a real (embedded) Postgres with the real migration.
// One PGlite instance for the suite; the tables are emptied before each test.
let pglite: Promise<import("@electric-sql/pglite").PGlite> | null = null;
function pg() {
  pglite ??= (async () => {
    const { PGlite } = await import("@electric-sql/pglite");
    const instance = new PGlite();
    await instance.exec(
      readFileSync(
        new URL("../../../../migrations/0015_vault_esh_identity.sql", import.meta.url),
        "utf8",
      ),
    );
    await instance.exec(
      readFileSync(
        new URL(
          "../../../../migrations/0017_vault_envelope_enrollment_action.sql",
          import.meta.url,
        ),
        "utf8",
      ),
    );
    return instance;
  })();
  return pglite;
}
runSuite("sql store on PGlite", async (opts) => {
  const instance = await pg();
  await instance.exec(
    "delete from vault_esh_grants; delete from vault_owner_envelopes; delete from vault_seat_identities",
  );
  const flags: Flags = { owner: true, esh: true };
  const sql = {
    query: async <T>(text: string, params?: unknown[]) =>
      (await instance.query<T>(text, params)).rows,
  };
  return {
    store: new SqlVault4Store({ getSql: async () => sql, ...(opts?.verifiers ?? defaultVerifiers(flags)) }),
    flags,
  };
});

describe("vault4 migration 0015 — SQL constraints on their own", () => {
  it("refuses admin envelopes, over-long or over-capped grants, and shared clients", async () => {
    const instance = await pg();
    await instance.exec(
      "delete from vault_esh_grants; delete from vault_owner_envelopes; delete from vault_seat_identities",
    );
    await instance.query(
      "insert into vault_seat_identities values ('seat-a', 'oc_client_a', true, 'owner:x', $1, null)",
      [NOW],
    );
    await assert.rejects(
      instance.query(
        "insert into vault_seat_identities values ('seat-b', 'oc_client_a', true, 'owner:x', $1, null)",
        [NOW],
      ),
    );
    await assert.rejects(
      instance.query(
        `insert into vault_owner_envelopes values
           ('seat-a', '["scope.admin"]'::jsonb, 'T2', null, 'owner:x', $1)`,
        [NOW],
      ),
    );
    const insertGrant = (id: string, expires: number, maxUses: number, uses = 0) =>
      instance.query(
        `insert into vault_esh_grants
           (grant_id, seat_id, oauth_client_id, session_id, actions, tier,
            issued_at, expires_at, max_uses, uses, entry_ids, signature, revoked_at)
         values ($1, 'seat-a', 'oc_client_a', 'session-a', '["entry.use"]'::jsonb, 'T2',
                 $2, $3, $4, $5, null, 'synthetic', null)`,
        [id, NOW, expires, maxUses, uses],
      );
    await assert.rejects(insertGrant("g-ttl", NOW + 7 * 86_400_000 + 1, 10));
    await assert.rejects(insertGrant("g-cap", NOW + 60_000, 11));
    await assert.rejects(insertGrant("g-zero", NOW + 60_000, 0));
    await assert.rejects(insertGrant("g-over", NOW + 60_000, 10, 11));
    await insertGrant("g-ok", NOW + 7 * 86_400_000, 10);
  });
});

describe("vault4 migration 0017 - envelope actions after the widening", () => {
  it("accepts service.enrollment in a seat envelope; admin actions still refuse", async () => {
    const instance = await pg();
    await instance.exec(
      "delete from vault_esh_grants; delete from vault_owner_envelopes; delete from vault_seat_identities",
    );
    await instance.query(
      "insert into vault_seat_identities values ('seat-a', 'oc_client_a', true, 'owner:x', $1, null)",
      [NOW],
    );
    await instance.query(
      `insert into vault_owner_envelopes values
         ('seat-a', '["service.enrollment", "entry.use"]'::jsonb, 'T3', null, 'owner:x', $1)`,
      [NOW],
    );
    await assert.rejects(
      instance.query(
        `insert into vault_owner_envelopes values
           ('seat-a', '["scope.admin"]'::jsonb, 'T2', null, 'owner:x', $1)`,
        [NOW],
      ),
    );
    // The grant table's identical 0015 CHECK is widened the same way.
    await instance.query(
      `insert into vault_esh_grants
         (grant_id, seat_id, oauth_client_id, session_id, actions, tier,
          issued_at, expires_at, max_uses, uses, entry_ids, signature, revoked_at)
       values ('g-enroll', 'seat-a', 'oc_client_a', 'session-a', '["service.enrollment"]'::jsonb, 'T3',
               $1, $2, 5, 0, null, 'synthetic', null)`,
      [NOW - 60_000, NOW + 3_600_000],
    );
    await assert.rejects(
      instance.query(
        `insert into vault_esh_grants
           (grant_id, seat_id, oauth_client_id, session_id, actions, tier,
            issued_at, expires_at, max_uses, uses, entry_ids, signature, revoked_at)
         values ('g-admin', 'seat-a', 'oc_client_a', 'session-a', '["scope.admin"]'::jsonb, 'T2',
                 $1, $2, 5, 0, null, 'synthetic', null)`,
        [NOW - 60_000, NOW + 3_600_000],
      ),
    );
  });
});

after(async () => {
  if (pglite) await (await pglite).close();
});
