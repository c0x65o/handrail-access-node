// Only public recipient data is needed to seal. Offline opening runs entirely
// inside an installed client with its own independent checkpoint.
import {
  createECDH,
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
  hkdfSync,
} from "node:crypto";
import { z } from "zod";
import {
  enc,
  dec,
  canonical,
  hash,
  sha,
  message,
  nonce,
  now,
  scope,
  signature,
  publicKey,
  recipientSchema,
  validateRecipient,
  checkedPin,
  requireStrict,
  type Factor,
  type Recipient,
  type Pin,
  type Policy,
} from "./strict.js";
import type { InstalledFido } from "./workstation.js";
import { catalog, type Snapshot } from "./catalog.js";

type Scope = Policy["scope"];
const digest = z
  .string()
  .length(43)
  .refine((s) => dec(s, 32).length === 32);
const integer = z.int().positive();
const entry = z.strictObject({
  id: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,124}$/),
  revision: integer,
  offlineHash: digest,
});
const checkpoint = z.strictObject({
  scope,
  head: digest,
  revision: integer,
  recipientHash: digest,
});
const manifest = checkpoint.extend({
  format: z.literal("access.offline.1"),
  created: integer,
  entries: z.array(entry),
});
const certificate = z.strictObject({
  manifest,
  recipient: recipientSchema,
  signature: z.string().max(100),
});
const block = z.strictObject({
  format: z.literal("access.offline.block.1"),
  jwe: z.string().max(75000),
});
const file = certificate.extend({ blocks: z.array(block) });
export type Block = z.infer<typeof block>;
export type Certificate = z.infer<typeof certificate>;
export type OfflineFile = z.infer<typeof file>;
export type Checkpoint = z.infer<typeof checkpoint>;
export function anchor(local: Pin): Checkpoint {
  const p = checkedPin(local).policy;
  requireStrict(p.offline && p.operations[0] === "vault.manage");
  return {
    scope: p.scope,
    head: hash(local),
    revision: p.revision,
    recipientHash: hash(p.offline),
  };
}
export function describe(s: Snapshot, created: number) {
  return manifest.parse({
    ...anchor(s.head),
    format: "access.offline.1",
    created,
    entries: catalog(s).entries.map(({ id, revision, offlineHash }) => ({
      id,
      revision,
      offlineHash,
    })),
  });
}
export const generateRecoveryPassword = () => enc(randomBytes(24));
function derive(
  s: Scope,
  r: Pick<Recipient, "id" | "sign" | "salt">,
  usb: InstalledFido,
  password: string,
  description: string,
) {
  requireStrict(
    typeof password === "string" &&
      password.isWellFormed() &&
      [...password].length >= 16 &&
      password.trim().length > 0 &&
      Buffer.byteLength(password) <= 1024,
  );
  const pwd = Buffer.from(password);
  try {
    const stretched = scryptSync(pwd, dec(r.salt, 32), 32, {
      N: 32768,
      r: 8,
      p: 3,
      maxmem: 64 * 1024 * 1024,
    });
    try {
      const prf = usb.offlineSecret(r, description);
      try {
        const raw = Buffer.from(
          hkdfSync(
            "sha256",
            prf,
            stretched,
            message("offline.key", [s, r.id, r.salt]),
            32,
          ),
        );
        try {
          const k = createECDH("prime256v1");
          k.setPrivateKey(raw);
          return k;
        } finally {
          raw.fill(0);
        }
      } finally {
        prf.fill(0);
      }
    } finally {
      stretched.fill(0);
    }
  } finally {
    pwd.fill(0);
  }
}
export function enrollRecovery(
  s: Scope,
  f: Factor,
  usb: InstalledFido,
  password: string,
  current?: Pin,
): Recipient {
  scope.parse(s);
  requireStrict(
    f.kind === "fido" && (!current || hash(anchor(current).scope) === hash(s)),
  );
  const salt = nonce(),
    parent = current ? hash(current) : "genesis";
  const key = enc(
    derive(
      s,
      { ...f, salt },
      usb,
      password,
      canonical(["enroll offline", s, parent, f.id]),
    ).getPublicKey(),
  );
  const proof = usb.attestRecipient(f, s, parent, salt, key);
  return validateRecipient(s, {
    format: "dual.1",
    id: f.id,
    sign: f.sign,
    key,
    salt,
    parent,
    proof,
  });
}

// RFC 7518 §4.6 ECDH-ES direct agreement, one SHA-256 Concat KDF round.
function header(
  s: Scope,
  r: Recipient,
  id: string,
  revision: number,
  point: Buffer,
) {
  return {
    alg: "ECDH-ES",
    enc: "A256GCM",
    apu: enc(message("offline.item", [hash(s), id, revision])),
    apv: hash(r),
    epk: {
      kty: "EC",
      crv: "P-256",
      x: enc(point.subarray(1, 33)),
      y: enc(point.subarray(33)),
    },
  };
}
function cek(shared: Buffer, h: ReturnType<typeof header>) {
  const framed = (v: Buffer) => {
    const n = Buffer.alloc(4);
    n.writeUInt32BE(v.length);
    return Buffer.concat([n, v]);
  };
  const input = Buffer.concat([
    Buffer.from([0, 0, 0, 1]),
    shared,
    framed(Buffer.from(h.enc)),
    framed(dec(h.apu)),
    framed(dec(h.apv)),
    Buffer.from([0, 0, 1, 0]),
  ]);
  try {
    return sha(input);
  } finally {
    input.fill(0);
    shared.fill(0);
  }
}
export function sealBlock(p: Policy, id: string, value: Buffer): Block {
  const r = p.offline;
  requireStrict(r && value.length > 0 && value.length <= 48000);
  const e = createECDH("prime256v1"),
    h = header(p.scope, r, id, p.revision, e.generateKeys()),
    aad = enc(Buffer.from(canonical(h))),
    iv = randomBytes(12);
  const key = cek(e.computeSecret(dec(r.key)), h);
  try {
    const c = createCipheriv("aes-256-gcm", key, iv);
    c.setAAD(Buffer.from(aad));
    const data = Buffer.concat([c.update(value), c.final()]);
    return {
      format: "access.offline.block.1",
      jwe: [aad, "", enc(iv), enc(data), enc(c.getAuthTag())].join("."),
    };
  } finally {
    key.fill(0);
  }
}
export function checkBlock(
  input: unknown,
  s: Scope,
  r: Recipient,
  row: z.infer<typeof entry>,
) {
  const b = block.parse(input);
  requireStrict(hash(b) === row.offlineHash);
  const parts = b.jwe.split(".");
  const [aad, empty, iv, data, tag] = parts;
  requireStrict(parts.length === 5 && empty === "");
  const epk = JSON.parse(dec(aad).toString()).epk;
  const point = Buffer.concat([
    Buffer.from([4]),
    dec(epk.x, 32),
    dec(epk.y, 32),
  ]);
  publicKey(enc(point));
  const h = header(s, r, row.id, row.revision, point);
  requireStrict(
    aad === enc(Buffer.from(canonical(h))) &&
      data.length > 0 &&
      data.length <= 64000,
  );
  return {
    b,
    point,
    h,
    aad,
    iv: dec(iv, 12),
    data: dec(data),
    tag: dec(tag, 16),
  };
}
function checkCertificate(input: unknown, expected: Checkpoint) {
  const c = certificate.parse(input),
    m = c.manifest;
  const { format, created, entries, ...a } = m;
  requireStrict(
    hash(checkpoint.parse(expected)) === hash(a) &&
      hash(c.recipient) === a.recipientHash &&
      created <= now(),
  );
  validateRecipient(a.scope, c.recipient);
  signature(a.scope.targetKey, message("offline.snapshot", m), c.signature);
  let last = "";
  for (const row of entries) {
    requireStrict(
      row.id > last && row.revision > 1 && row.revision <= m.revision,
    );
    last = row.id;
  }
  return c;
}
/** Caller holds a trusted exact head. Persist export progress by CAS outside the relay. */
export async function exportOffline(
  input: Certificate,
  expected: Checkpoint,
  read: (id: string) => Promise<unknown>,
  previousRevision: number,
): Promise<OfflineFile> {
  const c = checkCertificate(input, expected),
    blocks: Block[] = [];
  requireStrict(
    Number.isSafeInteger(previousRevision) &&
      previousRevision >= 0 &&
      c.manifest.revision > previousRevision,
  );
  for (const row of c.manifest.entries)
    blocks.push(
      checkBlock(
        await read(row.offlineHash),
        c.manifest.scope,
        c.recipient,
        row,
      ).b,
    );
  return { ...c, blocks };
}
export function inspectOffline(input: unknown, expected: Checkpoint) {
  const parsed = file.parse(input),
    { blocks, ...cert } = parsed,
    c = checkCertificate(cert, expected);
  requireStrict(blocks.length === c.manifest.entries.length);
  blocks.forEach((b, i) =>
    checkBlock(b, c.manifest.scope, c.recipient, c.manifest.entries[i]),
  );
  return { snapshot: parsed, ageSeconds: now() - c.manifest.created };
}
export function readOffline(
  input: unknown,
  current: Checkpoint,
  id: string,
  password: string,
  usb: InstalledFido,
  prior?: Checkpoint,
) {
  if (prior)
    requireStrict(
      hash(checkpoint.parse(current).scope) === hash(prior.scope) &&
        prior.revision < current.revision,
    );
  const { snapshot: s, ageSeconds } = inspectOffline(input, prior ?? current);
  const m = s.manifest,
    index = m.entries.findIndex((row) => row.id === id);
  requireStrict(index >= 0);
  const x = checkBlock(s.blocks[index], m.scope, s.recipient, m.entries[index]);
  const k = derive(
    m.scope,
    s.recipient,
    usb,
    password,
    canonical([
      prior ? "historical offline read" : "offline read",
      m.scope,
      m.head,
      m.revision,
      m.created,
      ageSeconds,
      id,
    ]),
  );
  requireStrict(enc(k.getPublicKey()) === s.recipient.key);
  const key = cek(k.computeSecret(x.point), x.h);
  try {
    const d = createDecipheriv("aes-256-gcm", key, x.iv);
    d.setAAD(Buffer.from(x.aad));
    d.setAuthTag(x.tag);
    return Buffer.concat([d.update(x.data), d.final()]);
  } finally {
    key.fill(0);
  }
}
