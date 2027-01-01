// library-first: echo.functions.search timed out twice on 2027-01-01; built on entry-transfer.ts and import.ts instead
/**
 * entry_create_key: the pure parts.
 *
 * The tool asks a service to make a new key and stores that key as a new
 * entry. An existing entry authenticates one HTTPS request to its own site, and
 * the one field of the JSON answer that holds the new key goes straight into
 * the vault. Neither the agent nor the owner sees it, so nobody has to paste
 * it. gateway.ts (entryCreateKeyPlan) owns policy, approval and the request;
 * storeNewEntry below is the only part that writes.
 *
 * Nothing here logs, and no error message echoes answer content.
 */
import { randomBytes } from "node:crypto";
import {
  EntryError,
  entryLabel,
  entryRef,
  MAX_SECRET_LENGTH,
  MIN_SECRET_LENGTH,
  openEntryVault,
  secretFingerprint,
  type CardsDeps,
  type EntryKind,
  type EntryMetadata,
} from "./cards.ts";

export const CREATE_KEY_CAPABILITY = "vault.entry.create_key";
export const CREATE_KEY_METHODS = ["POST", "PUT"] as const;
export const CREATE_KEY_KINDS = ["api_key", "oauth_token"] as const satisfies readonly EntryKind[];
export const DEFAULT_CREATE_KEY_PURPOSE = "created by the vault";

/**
 * Official key-management hosts that are neither the site nor api.<site>. An
 * entry of that site may be sent there by entry_create_key only. Adding a host
 * is a code change, never an argument.
 */
const KEY_HOSTS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "x.ai": ["management-api.x.ai"], // https://docs.x.ai/docs/management-api/auth
});

export function createKeyHosts(site: string): string[] {
  return [site, `api.${site}`, ...(Object.hasOwn(KEY_HOSTS, site) ? KEY_HOSTS[site] : [])];
}

/** A refusal of the agent's arguments. `message` is safe to return. */
export class CreateKeyInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CreateKeyInputError";
  }
}

const PATH_PATTERN = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}(?:\.[A-Za-z_$][A-Za-z0-9_$-]{0,63}|\[\d{1,3}\]){0,7}$/;

/** `apiKey`, `data.key` or `keys[0].secret` → its steps. */
export function parseFieldPath(name: string, value: unknown): Array<string | number> {
  if (typeof value !== "string" || !PATH_PATTERN.test(value)) {
    throw new CreateKeyInputError(`${name} must name one field of the JSON answer, such as apiKey, data.key or keys[0].secret`);
  }
  return [...value.matchAll(/[^.[\]]+/g)].map(([step], i) => (i > 0 && /^\d+$/.test(step) ? Number(step) : step));
}

/** The value at a path, own properties only. undefined when any step is missing. */
export function fieldAt(body: unknown, steps: ReadonlyArray<string | number>): unknown {
  let at: unknown = body;
  for (const step of steps) {
    if (at === null || typeof at !== "object" || !Object.hasOwn(at, step)) return undefined;
    at = (at as Record<string | number, unknown>)[step];
  }
  return at;
}

/** One opaque printable string without spaces, long enough to be redacted everywhere. */
export function isStorableKey(value: unknown): value is string {
  return typeof value === "string" && value.length >= MIN_SECRET_LENGTH && value.length <= MAX_SECRET_LENGTH && /^[\x21-\x7e]+$/.test(value);
}

/** The provider's own id of the new key, for revoking it later. Null unless it is short, plain and unrelated to the key. */
export function publicKeyId(value: unknown, secret: string | null): string | null {
  const id = typeof value === "number" && Number.isSafeInteger(value) ? String(value) : value;
  if (typeof id !== "string" || !/^[A-Za-z0-9_.:-]{1,64}$/.test(id)) return null;
  if (secret !== null && (secret.includes(id) || id.includes(secret))) return null;
  return id;
}

/** Field names of an answer, no values: enough to correct secret_path, nothing to leak. */
export function fieldNames(body: unknown, limit = 30): string[] {
  const names: string[] = [];
  const walk = (value: unknown, path: string, depth: number): void => {
    if (depth > 4 || value === null || typeof value !== "object" || Array.isArray(value)) return;
    for (const [key, child] of Object.entries(value)) {
      if (names.length >= limit) return;
      if (!/^[A-Za-z_$][A-Za-z0-9_$-]{0,39}$/.test(key)) continue;
      const here = path ? `${path}.${key}` : key;
      names.push(here);
      walk(child, here, depth + 1);
    }
  };
  walk(body, "", 0);
  return names;
}

export interface NewEntryIdentity {
  site: string;
  account: string;
  purpose: string;
  kind: EntryKind;
}

/**
 * Write a secret that exists nowhere else, then its row, in the same order the
 * importer uses. The write is tried twice, because losing it means a live key
 * that nobody holds. A row that cannot be added takes the secret out again.
 */
export async function storeNewEntry(identity: NewEntryIdentity, secret: string, deps: CardsDeps): Promise<EntryMetadata> {
  const v = openEntryVault(deps);
  const id = `ve_${randomBytes(16).toString("hex")}`;
  const row = { id, ...identity } as EntryMetadata;
  try {
    await v.writeSecret(row, secret);
  } catch {
    await v.writeSecret(row, secret);
  }
  try {
    return await v.entries.insert({
      id,
      ...identity,
      label: entryLabel(identity.site, identity.account, identity.purpose),
      fingerprint: secretFingerprint(secret),
      secret_length: secret.length,
      nowIso: v.nowIso,
    });
  } catch (err) {
    await v.destroySecret(row).catch(() => undefined);
    throw err;
  }
}

/** The identity must be free before anything is sent: a key made for a taken name could not be stored. */
export async function assertIdentityFree(identity: NewEntryIdentity, deps: CardsDeps): Promise<void> {
  const taken = await openEntryVault(deps).entries.findIdentity(identity.site, identity.account, identity.kind);
  if (taken) throw new EntryError("entry_exists", `The vault already has ${entryRef(taken.id)} for that site, account and kind. Nothing was sent.`);
}
