/**
 * Owner assertions for Vault 4 admin: the bridge between the owner
 * console's WebAuthn step-up and the v4 stores' injected owner verifier.
 *
 * When the console verifies a step-up assertion for a session
 * (owner-console.ts), it records the assertion here: assertion id, the
 * owner subject (the console's owner client id), and the verification
 * time. `ownerAssertionForSession` then mints the OwnerAssertion a v4
 * admin call presents, and `verifyRecordedOwnerAssertion` — the verifier
 * production injects into the v4 stores — accepts an assertion only if
 * it byte-matches a recorded one. Nothing else can produce an assertion
 * the stores will accept: a caller-invented assertion id is not in the
 * registry, and the stores additionally enforce method "webauthn" and
 * the ≤5-minute freshness window on every admin call.
 *
 * Records are process-local and expire with the freshness window; a
 * broker restart simply means the owner steps up again.
 */
import type { OwnerAssertion } from "./vault4-policy.ts";

const FRESH_MS = 5 * 60 * 1000;

interface Recorded {
  subject: string;
  authenticatedAtMs: number;
}

const recorded = new Map<string, Recorded>();

/** Called by owner-console.ts after a step-up assertion verifies. */
export function recordOwnerStepUp(assertionId: string, subject: string, atMs: number): void {
  // Opportunistic sweep so the map cannot grow without bound.
  for (const [id, rec] of recorded) {
    if (atMs - rec.authenticatedAtMs > FRESH_MS) recorded.delete(id);
  }
  recorded.set(assertionId, { subject, authenticatedAtMs: atMs });
}

/** The OwnerAssertion for a console session's latest step-up, or null. */
export function ownerAssertionForSession(
  assertionId: string | null | undefined,
  subject: string,
): OwnerAssertion | null {
  if (!assertionId) return null;
  const rec = recorded.get(assertionId);
  if (!rec || rec.subject !== subject) return null;
  return {
    subject,
    method: "webauthn",
    authenticatedAtMs: rec.authenticatedAtMs,
    assertionId,
  };
}

/** The v4 stores' production owner verifier: recorded assertions only. */
export function verifyRecordedOwnerAssertion(a: OwnerAssertion): boolean {
  const rec = recorded.get(a.assertionId);
  return !!rec && rec.subject === a.subject && rec.authenticatedAtMs === a.authenticatedAtMs;
}

/** Test hook: forget every recorded assertion. */
export function resetOwnerAssertionsForTests(): void {
  recorded.clear();
}
