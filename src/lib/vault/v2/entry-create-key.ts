// library-first: echo.functions.search timed out twice on 2027-01-01; built on entry-transfer.ts and import.ts instead
/**
 * entry_create_key: the pure parts.
 *
 * The tool asks a service to make a new key and stores it as a new entry, so
 * nobody has to copy or paste it. Each supported service is a RECIPE in this
 * file: the address, the request and the answer field that holds the key are
 * code, never arguments. An agent that could name the field could have the key
 * returned as something else, so it cannot. Adding a service is a reviewed code
 * change.
 *
 * gateway.ts (entryCreateKeyPlan) owns policy, approval and the request;
 * storeNewEntry below is the only part that writes. Nothing here logs, and no
 * error message echoes answer content.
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
export const DEFAULT_CREATE_KEY_PURPOSE = "created by the vault";

/** A refusal of the agent's arguments. `message` is safe to return. */
export class CreateKeyInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CreateKeyInputError";
  }
}

export interface KeyRequest {
  host: string;
  path: string;
  bodyText: string;
  /** What the owner is shown about the key, in full. */
  shown: string;
}

interface KeyRecipe {
  /** Builds the one request this service gets. Throws CreateKeyInputError. */
  request(name: string, args: Record<string, unknown>): KeyRequest;
  secretField: string;
  idField: string;
  keyPattern: RegExp;
}

const TEAM_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const XAI_PERMISSION = /^api-key:(?:model|endpoint):(?:\*|[a-z0-9][a-z0-9._/-]{0,39})$/;

const RECIPES: Readonly<Record<string, KeyRecipe>> = Object.freeze({
  // https://docs.x.ai/docs/management-api/auth ("Create an API key"), read 2027-01-01.
  "x.ai": {
    request(name, args) {
      if (typeof args.team_id !== "string" || !TEAM_ID.test(args.team_id)) throw new CreateKeyInputError("team_id must be the x.ai team's ID, a lowercase UUID");
      const acls = args.permissions;
      if (!Array.isArray(acls) || acls.length < 1 || acls.length > 4 || !acls.every((acl) => typeof acl === "string" && XAI_PERMISSION.test(acl))) {
        throw new CreateKeyInputError("permissions must be 1 to 4 entries such as api-key:model:* or api-key:endpoint:chat");
      }
      return {
        host: "management-api.x.ai",
        path: `/auth/teams/${args.team_id}/api-keys`,
        bodyText: JSON.stringify({ name, acls }),
        shown: `team ${args.team_id}, permissions ${acls.join(" ")}`,
      };
    },
    secretField: "apiKey",
    idField: "apiKeyId",
    keyPattern: /^xai-[A-Za-z0-9_-]{20,500}$/,
  },
});

export const CREATE_KEY_SERVICES: readonly string[] = Object.freeze(Object.keys(RECIPES));

export function keyRecipe(service: unknown): KeyRecipe {
  if (typeof service !== "string" || !Object.hasOwn(RECIPES, service)) {
    throw new CreateKeyInputError(`service must be one of: ${CREATE_KEY_SERVICES.join(", ")}`);
  }
  return RECIPES[service];
}

/** The name of the key at the service and of the new entry. Short and plain, so the owner sees all of it. */
export function parseKeyName(value: unknown): string {
  if (typeof value !== "string" || !/^[a-z0-9][a-z0-9._-]{1,39}$/.test(value)) {
    throw new CreateKeyInputError("new_account must be 2 to 40 lowercase letters, digits, dots, dashes or underscores");
  }
  return value;
}

/**
 * The key and its public id from the RAW answer. `secret` is null when the
 * answer has no key of that service's form; `id` is null unless it is short,
 * plain and neither a key nor part of one.
 */
export function readCreatedKey(recipe: Pick<KeyRecipe, "secretField" | "idField" | "keyPattern">, text: string): { secret: string | null; id: string | null } {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return { secret: null, id: null };
  }
  const own = (field: string): unknown => (body !== null && typeof body === "object" && Object.hasOwn(body, field) ? (body as Record<string, unknown>)[field] : undefined);
  const value = own(recipe.secretField);
  const secret =
    typeof value === "string" && value.length >= MIN_SECRET_LENGTH && value.length <= MAX_SECRET_LENGTH && recipe.keyPattern.test(value) ? value : null;
  const named = own(recipe.idField);
  const id = typeof named === "string" && TEAM_ID.test(named) && !(typeof value === "string" ? value : "").includes(named) ? named : null;
  return { secret, id };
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
 * that nobody holds. The secret is taken out again only when the store says the
 * name was taken. After any other failure the row may still arrive, so the
 * secret stays: it may be the only copy.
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
    // The row can be there even though the insert reported a failure. Destroying its secret would leave a dead entry.
    const added = await v.entries.get(id).catch(() => undefined);
    if (added) return added;
    if (err instanceof EntryError && err.code === "entry_exists") await v.destroySecret(row).catch(() => undefined);
    throw err;
  }
}

/** The identity must be free before anything is sent: a key made for a taken name could not be stored. */
export async function assertIdentityFree(identity: NewEntryIdentity, deps: CardsDeps): Promise<void> {
  const taken = await openEntryVault(deps).entries.findIdentity(identity.site, identity.account, identity.kind);
  if (taken) throw new EntryError("entry_exists", `The vault already has ${entryRef(taken.id)} for that site, account and kind. Nothing was sent.`);
}
