import { z } from "zod";

const b64 = z.string().regex(/^[A-Za-z0-9_-]+$/);
const id = b64.length(43);
const point = b64.length(87); // 65-byte uncompressed P-256 point
// PostgreSQL cannot store NUL or lone surrogates.
const storable = (s: string) => !s.includes("\0") && s.isWellFormed();
const label = z.string().max(200).refine(storable);
// Only ciphertext lengths are visible here: 12-byte IV plus 16-byte tag minimum.
const box = b64.min(39).max(65536);
export const uuid = z.uuid();
export const itemId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/);
export const audience = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/);
const externalId = z.string().trim().min(1).max(256).refine(storable);
const sensitivity = z.enum(["protected", "critical"]);
const wrap = z.strictObject({
  device: id,
  ephemeral: point,
  box: b64.length(80),
});
export const deviceRecord = z
  .strictObject({
    kind: z.enum(["fido2_prf", "mobile_ecdh", "master_escrow"]),
    label: label.refine((s) => s.length > 0),
    publicKey: b64.length(122), // 91-byte P-256 SPKI
    agreement: point,
    credentialId: b64.min(16).max(1400).optional(),
  })
  .refine((d) => (d.kind === "mobile_ecdh") === !d.credentialId);
const sealed = {
  item: itemId,
  version: z.number().int().min(1).max(1_000_000),
  sensitivity,
  label,
  box,
};
export const action = z.discriminatedUnion("op", [
  z.strictObject({
    op: z.literal("onboard"),
    device: deviceRecord,
    wraps: z.array(wrap).min(2).max(12),
  }),
  z.strictObject({ op: z.literal("join"), device: deviceRecord }),
  z.strictObject({ op: z.enum(["enroll", "recover"]), wrap }),
  z.strictObject({ op: z.literal("replace"), target: id, wrap }),
  z.strictObject({ op: z.literal("revoke"), target: id }),
  z.strictObject({ op: z.enum(["unlock", "export"]) }),
  z.strictObject({ op: z.enum(["put", "update"]), ...sealed }),
  z.strictObject({
    op: z.literal("get"),
    item: itemId,
    version: sealed.version.optional(),
  }),
  z.strictObject({
    op: z.literal("migrate"),
    items: z.array(z.strictObject(sealed)).min(1).max(200),
  }),
  z.strictObject({
    op: z.literal("grant"),
    grant: uuid,
    item: itemId,
    version: sealed.version,
    audience,
    seconds: z.number().int().min(1).max(300),
    hash: id,
    box,
  }),
]);
const keyBox = b64.min(100).max(1024);
const proof = z.strictObject({
  signature: b64.max(1024),
  authenticatorData: b64.max(4096).optional(),
  clientDataJSON: b64.max(8192).optional(),
});
const user = externalId;
const context = z
  .record(
    z.string().max(64).refine(storable),
    z.union([
      z.string().max(512).refine(storable),
      z.number().int(),
      z.boolean(),
      z.null(),
    ]),
  )
  .refine((c) => Object.keys(c).length <= 24);
export const input = {
  consumer: z.strictObject({
    externalId,
    name: z.string().trim().min(1).max(200).refine(storable),
    origins: z.array(z.string().max(300)).max(20).default([]),
  }),
  consumerId: z.strictObject({ consumerId: uuid }),
  rotate: z.strictObject({
    consumerId: uuid,
    overlapSeconds: z.number().int().min(0).max(604800).default(86400),
  }),
  tenant: z.strictObject({ externalId, name: label.default("") }),
  none: z.strictObject({}),
  vault: z.strictObject({
    tenantId: uuid,
    scopeLabel: z
      .string()
      .regex(/^[a-z0-9][a-z0-9._:-]{0,127}$/)
      .default("msp"),
    name: label.default(""),
  }),
  tenantId: z.strictObject({ tenantId: uuid }),
  vaultId: z.strictObject({ vaultId: uuid }),
  begin: z.strictObject({
    vaultId: uuid,
    operation: z.enum([
      "onboard",
      "join",
      "enroll",
      "replace",
      "revoke",
      "recover",
      "unlock",
      "put",
      "update",
      "get",
      "migrate",
      "export",
    ]),
    user,
    deviceKind: z.enum(["fido2_prf", "mobile_ecdh"]).optional(),
    item: itemId.optional(),
    context: context.default({}),
  }),
  finish: z.strictObject({
    ticket: id,
    actor: id,
    action,
    proof,
    keyBox: keyBox.optional(),
  }),
  ticket: z.strictObject({ ticket: id }),
  receipt: z.strictObject({ receipt: id }),
  grant: z.strictObject({
    vaultId: uuid,
    item: itemId,
    audience,
    seconds: z.number().int().min(1).max(300).default(60),
    reason: z.string().trim().min(1).max(500).refine(storable),
    user,
    context: context.default({}),
  }),
  redeem: z.strictObject({ grantId: uuid, audience, proof: id }),
  grantId: z.strictObject({ grantId: uuid, user }),
  page: z.strictObject({
    vaultId: uuid,
    after: z.number().int().min(0).default(0),
    limit: z.number().int().min(1).max(500).default(200),
  }),
  items: z.strictObject({
    vaultId: uuid,
    after: z.string().max(200).default(""),
    limit: z.number().int().min(1).max(500).default(200),
  }),
  master: z.strictObject({
    bootstrap: z.string().max(512),
    ticket: id,
    device: deviceRecord,
    keyBox,
    proof,
  }),
};
