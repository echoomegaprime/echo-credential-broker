/**
 * The real ESH grant verifier for Vault 4.0: OpenSSH SSHSIG (the format
 * `ssh-keygen -Y sign` produces and ESH's human-principal signing uses),
 * Ed25519 only.
 *
 * Verification contract ("ESH grant payload v1"): the grant's `signature`
 * field carries an armored SSH SIGNATURE over the canonical JSON
 * (contracts.ts canonicalJson) of exactly these fields, with these names:
 *
 *   { actions, entry_ids, expires_at, grant_id, issued_at, max_uses,
 *     oauth_client_id, seat_id, session_id, tier }
 *
 * (actions and entry_ids sorted; entry_ids null when the grant is not
 * entry-scoped; times are epoch milliseconds; uses/revocation are broker
 * state and are never signed.) The signature's namespace must equal the
 * configured namespace and the public key embedded in the signature blob
 * must byte-match one of the configured trusted signer keys — a signature
 * from any other key, however well-formed, does not verify.
 *
 * Anything malformed, any other key algorithm, any other hash algorithm
 * than sha512/sha256, a wrong namespace, or a payload mismatch returns
 * false. This function never throws and never logs key material.
 */
import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { canonicalJson } from "../v2/contracts.ts";
import type { EshGrant } from "./vault4-policy.ts";

export const ESH_GRANT_NAMESPACE_DEFAULT = "echo-vault-esh-grant";
const SSHSIG_MAGIC = Buffer.from("SSHSIG", "latin1");
const ARMOR_BEGIN = "-----BEGIN SSH SIGNATURE-----";
const ARMOR_END = "-----END SSH SIGNATURE-----";

// ---------------------------------------------------------------------------
// SSH wire-format reader (uint32 length-prefixed strings only)
// ---------------------------------------------------------------------------

class Reader {
  private off = 0;
  private readonly buf: Buffer;
  constructor(buf: Buffer) {
    this.buf = buf;
  }
  bytes(n: number): Buffer {
    if (n < 0 || this.off + n > this.buf.length) throw new Error("short buffer");
    const out = this.buf.subarray(this.off, this.off + n);
    this.off += n;
    return out;
  }
  u32(): number {
    return this.bytes(4).readUInt32BE(0);
  }
  string(): Buffer {
    return this.bytes(this.u32());
  }
  get done(): boolean {
    return this.off === this.buf.length;
  }
}

/** Parse an OpenSSH one-line public key ("ssh-ed25519 AAAA… comment") to its raw 32 key bytes. */
export function parseEd25519PublicKey(line: string): Buffer | null {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2 || parts[0] !== "ssh-ed25519") return null;
  let blob: Buffer;
  try {
    blob = Buffer.from(parts[1], "base64");
  } catch {
    return null;
  }
  try {
    const r = new Reader(blob);
    if (r.string().toString("latin1") !== "ssh-ed25519") return null;
    const raw = r.string();
    return raw.length === 32 && r.done ? Buffer.from(raw) : null;
  } catch {
    return null;
  }
}

function ed25519KeyObject(raw: Buffer): KeyObject {
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") },
    format: "jwk",
  });
}

function dearmor(armored: string): Buffer | null {
  const begin = armored.indexOf(ARMOR_BEGIN);
  const end = armored.indexOf(ARMOR_END);
  if (begin < 0 || end < 0 || end <= begin) return null;
  const b64 = armored.slice(begin + ARMOR_BEGIN.length, end).replace(/[^A-Za-z0-9+/=]/g, "");
  try {
    return Buffer.from(b64, "base64");
  } catch {
    return null;
  }
}

/**
 * Verify an armored SSHSIG signature over `payload` against one raw Ed25519
 * key. Returns the embedded key bytes on success (so the caller can compare
 * them with the trusted set itself), or null on any failure.
 */
export function verifySshsig(armored: string, payload: Buffer, namespace: string): Buffer | null {
  const blob = dearmor(armored);
  if (!blob) return null;
  try {
    const r = new Reader(blob);
    if (!r.bytes(6).equals(SSHSIG_MAGIC)) return null;
    if (r.u32() !== 1) return null;
    const pubkeyBlob = r.string();
    const ns = r.string().toString("utf8");
    r.string(); // reserved
    const hashAlg = r.string().toString("latin1");
    const sigBlob = r.string();
    if (!r.done || ns !== namespace) return null;
    if (hashAlg !== "sha512" && hashAlg !== "sha256") return null;

    const kr = new Reader(pubkeyBlob);
    if (kr.string().toString("latin1") !== "ssh-ed25519") return null;
    const rawKey = kr.string();
    if (rawKey.length !== 32 || !kr.done) return null;

    const sr = new Reader(sigBlob);
    if (sr.string().toString("latin1") !== "ssh-ed25519") return null;
    const signature = sr.string();
    if (signature.length !== 64 || !sr.done) return null;

    // The signed message: magic + namespace + reserved + hash name + H(payload).
    const digest = createHash(hashAlg).update(payload).digest();
    const w = (b: Buffer): Buffer => {
      const len = Buffer.alloc(4);
      len.writeUInt32BE(b.length, 0);
      return Buffer.concat([len, b]);
    };
    const signed = Buffer.concat([
      SSHSIG_MAGIC,
      w(Buffer.from(ns, "utf8")),
      w(Buffer.alloc(0)),
      w(Buffer.from(hashAlg, "latin1")),
      w(digest),
    ]);
    const ok = cryptoVerify(null, signed, ed25519KeyObject(Buffer.from(rawKey)), signature);
    return ok ? Buffer.from(rawKey) : null;
  } catch {
    return null;
  }
}

/** The exact signed payload for a grant (ESH grant payload v1, see header). */
export function eshGrantPayload(grant: EshGrant): Buffer {
  return Buffer.from(
    canonicalJson({
      actions: [...grant.actions].sort(),
      entry_ids: grant.entryIds == null ? null : [...grant.entryIds].sort(),
      expires_at: grant.expiresAtMs,
      grant_id: grant.grantId,
      issued_at: grant.issuedAtMs,
      max_uses: grant.maxUses,
      oauth_client_id: grant.oauthClientId,
      seat_id: grant.seatId,
      session_id: grant.sessionId,
      tier: grant.tier,
    }),
    "utf8",
  );
}

export interface EshVerifierOptions {
  /** OpenSSH one-line public keys of the trusted ESH signers (the human principal's keys). */
  trustedSignerKeys: string[];
  /** SSHSIG namespace. Default: ESH_GRANT_NAMESPACE_DEFAULT. */
  namespace?: string;
}

/**
 * Build the `verifyEshGrant` the Vault 4 store requires. No trusted keys
 * configured → every grant fails verification (fail closed).
 */
export function createEshGrantVerifier(opts: EshVerifierOptions): (grant: EshGrant) => boolean {
  const namespace = opts.namespace ?? ESH_GRANT_NAMESPACE_DEFAULT;
  const trusted = new Set<string>();
  for (const line of opts.trustedSignerKeys) {
    const raw = parseEd25519PublicKey(line);
    if (raw) trusted.add(raw.toString("base64"));
  }
  return (grant: EshGrant): boolean => {
    if (trusted.size === 0 || typeof grant.signature !== "string" || !grant.signature) return false;
    const embedded = verifySshsig(grant.signature, eshGrantPayload(grant), namespace);
    return embedded !== null && trusted.has(embedded.toString("base64"));
  };
}
