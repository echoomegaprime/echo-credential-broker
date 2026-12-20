/**
 * ESH grant verifier tests. The positive vector is REAL: generated with
 * OpenSSH ssh-keygen (-Y sign, namespace "echo-vault-esh-grant") over the
 * canonical payload of the synthetic grant below, and independently
 * confirmed with `ssh-keygen -Y verify` before being embedded here. The
 * keypair is a throwaway test key created for this fixture; it signs
 * nothing real and its private half was never committed.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { createEshGrantVerifier, eshGrantPayload, parseEd25519PublicKey } from "./esh-verifier.ts";
import type { EshGrant } from "./vault4-policy.ts";

const SIGNER_PUB =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJneWmWUODCohW9SwvRy7gYs48mWCMKJW1qtPxeaChfk synthetic-esh-test-signer";
const OTHER_PUB =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJneWmWUODCohW9SwvRy7gYs48mWCMKJW1qtPxeaChfl synthetic-other-key";
const SIGNATURE = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgmd5aZZQ4MKiFb1LC9HLuBizjyZ
YIwolbWq0/F5oKF+QAAAAUZWNoby12YXVsdC1lc2gtZ3JhbnQAAAAAAAAABnNoYTUxMgAA
AFMAAAALc3NoLWVkMjU1MTkAAABANOZgP8QA+p9zU5B7/QSvrKPQ9BY9jNLuZ7rmEQOkYE
6iaiHjiDLI1KrdhsvJjXpgMaQYyBJzVw42efgjLE9/Bg==
-----END SSH SIGNATURE-----`;

const grant = (o: Partial<EshGrant> = {}): EshGrant => ({
  grantId: "grant-vector-1",
  seatId: "seat-vector",
  oauthClientId: "oc_client_vector",
  sessionId: "session-vector",
  actions: ["entry.use", "metadata.read"],
  tier: "T2",
  issuedAtMs: 1797900000000,
  expiresAtMs: 1798000000000,
  maxUses: 10,
  uses: 0,
  entryIds: ["ve_11111111111111111111111111111111"],
  signature: SIGNATURE,
  ...o,
});

test("the fixture grant's payload is the exact canonical string that was signed", () => {
  assert.equal(
    eshGrantPayload(grant()).toString("utf8"),
    '{"actions":["entry.use","metadata.read"],"entry_ids":["ve_11111111111111111111111111111111"],"expires_at":1798000000000,"grant_id":"grant-vector-1","issued_at":1797900000000,"max_uses":10,"oauth_client_id":"oc_client_vector","seat_id":"seat-vector","session_id":"session-vector","tier":"T2"}',
  );
});

test("a real ssh-keygen SSHSIG signature verifies for a trusted signer", () => {
  const verify = createEshGrantVerifier({ trustedSignerKeys: [SIGNER_PUB] });
  assert.equal(verify(grant()), true);
});

test("action order in the grant does not matter (payload sorts)", () => {
  const verify = createEshGrantVerifier({ trustedSignerKeys: [SIGNER_PUB] });
  assert.equal(verify(grant({ actions: ["metadata.read", "entry.use"] })), true);
});

test("any signed-field change breaks verification", () => {
  const verify = createEshGrantVerifier({ trustedSignerKeys: [SIGNER_PUB] });
  for (const mutation of [
    { maxUses: 50 },
    { tier: "T3" },
    { expiresAtMs: 1798000000001 },
    { seatId: "seat-other" },
    { oauthClientId: "oc_other" },
    { sessionId: "session-other" },
    { entryIds: ["ve_22222222222222222222222222222222"] },
    { entryIds: null },
    { actions: ["entry.use"] },
  ]) {
    assert.equal(verify(grant(mutation)), false, JSON.stringify(mutation));
  }
});

test("an untrusted signer key does not verify, and no keys configured denies everything", () => {
  assert.equal(createEshGrantVerifier({ trustedSignerKeys: [OTHER_PUB] })(grant()), false);
  assert.equal(createEshGrantVerifier({ trustedSignerKeys: [] })(grant()), false);
});

test("wrong namespace, garbage and truncated signatures fail closed", () => {
  const verify = createEshGrantVerifier({ trustedSignerKeys: [SIGNER_PUB], namespace: "other-namespace" });
  assert.equal(verify(grant()), false);
  const verifyDefault = createEshGrantVerifier({ trustedSignerKeys: [SIGNER_PUB] });
  assert.equal(verifyDefault(grant({ signature: "not a signature" })), false);
  assert.equal(verifyDefault(grant({ signature: SIGNATURE.slice(0, 60) })), false);
  assert.equal(verifyDefault(grant({ signature: "" })), false);
});

test("parseEd25519PublicKey accepts only well-formed ssh-ed25519 lines", () => {
  assert.equal(parseEd25519PublicKey(SIGNER_PUB)?.length, 32);
  assert.equal(parseEd25519PublicKey("ssh-rsa AAAAB3NzaC1yc2E="), null);
  assert.equal(parseEd25519PublicKey("ssh-ed25519 !!!not-base64!!!"), null);
  assert.equal(parseEd25519PublicKey(""), null);
});
