import {
  createHash,
  createPublicKey,
  ECDH,
  verify,
  randomBytes,
} from "node:crypto";
import { z } from "zod";

// The wire subset excludes floats, Unicode, optional properties and ambiguous encodings.
export function requireStrict(ok: unknown): asserts ok {
  if (!ok) throw Error("strict owner verification failed");
}
export const enc = (b: Uint8Array) => Buffer.from(b).toString("base64url");
export function dec(s: string, n?: number) {
  const b = Buffer.from(s, "base64url");
  requireStrict(enc(b) === s && (n === undefined || b.length === n));
  return b;
}
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (
    v &&
    typeof v === "object" &&
    Object.getPrototypeOf(v) === Object.prototype
  ) {
    const obj = v as Record<string, unknown>;
    return (
      "{" +
      Object.keys(obj)
        .sort()
        .map((k) => canonical(k) + ":" + canonical(obj[k]))
        .join(",") +
      "}"
    );
  }
  requireStrict(
    (typeof v === "string" && /^[ -~]*$/.test(v)) ||
      (Number.isSafeInteger(v) && Number(v) >= 0),
  );
  return JSON.stringify(v);
}
export const sha = (v: string | Buffer) =>
  createHash("sha256").update(v).digest();
export const hash = (v: unknown) => enc(sha(canonical(v)));
export const message = (purpose: string, v: unknown) =>
  Buffer.from(canonical(["access.owner.3", purpose, v]));
export const nonce = () => enc(randomBytes(32));
export const rp = "owner.access.invalid";
export function publicKey(key: string) {
  const p = dec(key, 65);
  requireStrict(
    p[0] === 4 && Buffer.from(ECDH.convertKey(p, "prime256v1")).equals(p),
  );
  return createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: enc(p.subarray(1, 33)),
      y: enc(p.subarray(33)),
    },
  });
}
const id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$/);
const binary = z
  .string()
  .min(1)
  .max(90000)
  .refine((s) => enc(Buffer.from(s, "base64url")) === s);
const digest = binary.length(43);
const point = binary.length(87).refine((s) => !!publicKey(s));
const number = z.int().positive();
export const factorSchema = z.strictObject({
  id: binary.min(22).max(1366),
  kind: z.enum(["phone", "fido"]),
  sign: point,
  wrap: point,
});
export type Factor = z.infer<typeof factorSchema>;
export const scope = z.strictObject({
  app: id,
  tenant: id,
  resource: id,
  target: id,
  audience: id,
  targetKey: point,
  updateKey: point,
});
export const recipientSchema = z.strictObject({
  format: z.literal("dual.1"),
  id: binary.min(22).max(1366),
  sign: point,
  key: point,
  salt: digest,
  parent: z.union([digest, z.literal("genesis")]),
  proof: z.strictObject({
    kind: z.literal("fido"),
    id: binary,
    signature: binary.max(100),
    client: binary.max(1024),
    auth: binary.max(512),
  }),
});
export type Recipient = z.infer<typeof recipientSchema>;
export function validateRecipient(s: Policy["scope"], input: Recipient) {
  const r = recipientSchema.parse(input);
  requireStrict(new Set([s.targetKey, s.updateKey, r.key, r.sign]).size === 4);
  verifyFactor(
    { kind: "fido", sign: r.sign, id: r.id, wrap: r.key },
    message("offline.enroll", [s, r.parent, r.id, r.salt, r.key]),
    r.proof,
  );
  return r;
}
const policySchema = z.strictObject({
  offline: recipientSchema.optional(),
  v: z.literal(3),
  scope,
  revision: number,
  previous: z.union([digest, z.literal("genesis")]),
  credentialVersion: number,
  operations: z.array(id).min(1).max(32),
  maxSeconds: number.max(300),
  factors: z.array(factorSchema).min(1).max(3),
});
export type Policy = z.infer<typeof policySchema>;
const unique = (values: string[]) => new Set(values).size === values.length;
export function policy(input: unknown) {
  const p = policySchema.parse(input),
    f = p.factors;
  const phones = f.filter((x) => x.kind === "phone").length;
  requireStrict(
    (p.revision === 1
      ? p.previous === "genesis" && phones === 1 && f.length >= 2
      : p.previous !== "genesis") &&
      phones <= 1 &&
      f.length - phones <= 2 &&
      unique(f.map((x) => x.id)) &&
      unique([
        p.scope.targetKey,
        p.scope.updateKey,
        ...f.flatMap((x) => [x.sign, x.wrap]),
      ]) &&
      unique(p.operations),
  );
  if (p.offline) {
    const r = validateRecipient(p.scope, p.offline);
    requireStrict(
      f.length === 2 &&
        f[0].kind === "phone" &&
        f[1].kind === "fido" &&
        f[1].id === r.id &&
        f[1].sign === r.sign &&
        !f.some((x) => [x.sign, x.wrap].includes(r.key)) &&
        p.revision === p.credentialVersion &&
        p.maxSeconds === 60 &&
        (p.revision !== 1 || r.parent === "genesis") &&
        (canonical(p.operations) === '["vault.manage"]' ||
          (p.operations.length === 2 &&
            p.operations[0] === "vault.entry" &&
            p.operations[1].startsWith("id."))),
    );
  }
  return p;
}
const wrap = z.strictObject({
  id: binary,
  ephemeral: point,
  box: binary.length(80),
});
export const vaultCatalog = z.strictObject({
  action: z.enum(["setup", "create", "update", "remove", "rekey"]),
  item: id,
  entries: z.array(
    z.strictObject({
      id,
      revision: number,
      previous: z.union([digest, z.literal("genesis")]),
      sealHash: digest,
      offlineHash: digest.optional(),
    }),
  ),
});
const sealed = z.strictObject({
  catalog: vaultCatalog.optional(),
  policyHash: digest,
  box: binary.min(39),
  wraps: z.array(wrap).max(3),
});
export type Sealed = z.infer<typeof sealed>;
export type Pin = { policy: Policy; sealHash: string };
export function pin(p: Policy, s: Sealed): Pin {
  const checked = policy(p),
    data = sealed.parse(s);
  requireStrict(
    (data.catalog === undefined ||
      canonical(checked.operations) === '["vault.manage"]') &&
      data.policyHash === hash(checked) &&
      canonical(data.wraps.map((x) => x.id)) ===
        canonical(checked.factors.map((x) => x.id)),
  );
  return { policy: checked, sealHash: hash(data) };
}
export function checkedPin(input: Pin) {
  const out = z
    .strictObject({ policy: policySchema, sealHash: digest })
    .parse(input);
  policy(out.policy);
  return out;
}
export function additions(old: Pin, next: Pin) {
  const a = checkedPin(old).policy,
    b = checkedPin(next).policy;
  requireStrict(
    b.previous === hash(old) &&
      b.revision === a.revision + 1 &&
      b.credentialVersion === a.credentialVersion + 1 &&
      hash(a.scope) === hash(b.scope) &&
      old.sealHash !== next.sealHash,
  );
  requireStrict(!!a.offline === !!b.offline);
  if (a.offline && b.offline) {
    requireStrict(
      canonical(a.operations) === canonical(b.operations) &&
        b.factors.some((f) => a.factors.some((x) => hash(f) === hash(x))),
    );
    if (hash(a.offline) !== hash(b.offline))
      requireStrict(
        b.offline.parent === hash(old) &&
          b.offline.salt !== a.offline.salt &&
          b.offline.key !== a.offline.key,
      );
  }
  return b.factors.filter((f) => {
    if (a.factors.some((x) => hash(x) === hash(f))) return false;
    requireStrict(
      a.factors.every(
        (x) =>
          x.id !== f.id &&
          ![x.sign, x.wrap].some((k) => k === f.sign || k === f.wrap),
      ),
    );
    return true;
  });
}
export const vaultActions = [
  "vault.ai",
  "vault.ssh",
  "vault.session",
  "vault.read",
  "vault.suspend",
] as const;
const intent = z.strictObject({
  item: id.optional(),
  version: number.optional(),
  operation: id,
  payloadHash: digest,
  requester: id,
  sessionKey: point,
  seconds: number,
});
export type Intent = z.infer<typeof intent>;
const request = z.strictObject({
  v: z.literal(3),
  scope,
  revision: number,
  policyHash: digest,
  sealHash: digest,
  credentialVersion: number,
  nonce: digest,
  issued: number,
  expires: number,
  mode: z.enum(["execute", "rotate"]),
  intent,
});
export type Request = z.infer<typeof request>;
const ticket = z.strictObject({ request, signature: binary.max(100) });
export type Ticket = z.infer<typeof ticket>;
export function signature(key: string, bytes: Buffer, sig: string) {
  requireStrict(verify("sha256", bytes, publicKey(key), dec(sig)));
}
export const now = () => Math.floor(Date.now() / 1000);
export function review(local: Pin, input: Ticket, next?: Pin, at = now()) {
  const p = checkedPin(local).policy,
    t = ticket.parse(input),
    r = t.request,
    i = r.intent;
  requireStrict(
    hash(r.scope) === hash(p.scope) &&
      r.revision === p.revision &&
      r.policyHash === hash(p) &&
      r.sealHash === local.sealHash &&
      r.credentialVersion === p.credentialVersion &&
      r.issued <= at &&
      r.expires > at &&
      r.expires > r.issued &&
      r.expires - r.issued <= 60 &&
      i.seconds <= p.maxSeconds,
  );
  signature(p.scope.targetKey, message("challenge", r), t.signature);
  const scoped = !!p.offline && r.mode === "execute";
  if (scoped) {
    requireStrict(
      p.operations[0] === "vault.manage" &&
        i.item &&
        i.version &&
        vaultActions.some((a) => a === i.operation),
    );
    if (i.operation === "vault.suspend")
      requireStrict(
        i.item === "all" &&
          i.version === p.revision &&
          p.factors.some((f) => hash(["suspend", f.id]) === i.payloadHash),
      );
  } else requireStrict(i.item === undefined && i.version === undefined);
  if (r.mode === "rotate") {
    requireStrict(
      next && i.operation === "rotate" && i.payloadHash === hash(next),
    );
    additions(local, next);
  } else requireStrict(!next && (scoped || p.operations.includes(i.operation)));
  return canonical(next ? [r, next] : [r]);
}
const proof = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("phone"),
    id: binary,
    signature: binary.max(100),
  }),
  z.strictObject({
    kind: z.literal("fido"),
    id: binary,
    signature: binary.max(100),
    client: binary.max(1024),
    auth: binary.max(512),
  }),
]);
export type Proof = z.infer<typeof proof>;
export function verifyFactor(f: Factor, body: Buffer, input: Proof) {
  const a = proof.parse(input);
  requireStrict(a.kind === f.kind && a.id === f.id);
  if (a.kind === "phone") return signature(f.sign, body, a.signature);
  // Native adapter produces exactly this client data. PRF is never requested on approval.
  const client = dec(a.client),
    auth = dec(a.auth, 37);
  requireStrict(
    client.equals(
      Buffer.from(
        JSON.stringify({
          type: "webauthn.get",
          challenge: enc(sha(body)),
          origin: "https://" + rp,
          crossOrigin: false,
        }),
      ),
    ) &&
      auth.subarray(0, 32).equals(sha(rp)) &&
      auth[32] === 5,
  );
  signature(f.sign, Buffer.concat([auth, sha(client)]), a.signature);
}
export function owner(local: Pin, t: Ticket, a: Proof) {
  const f = local.policy.factors.find((x) => x.id === a.id);
  requireStrict(f);
  verifyFactor(f, message("approve", t.request), a);
}
export function possession(local: Pin, required: Factor[], proofs: Proof[]) {
  requireStrict(required.length === proofs.length);
  required.forEach((f, i) =>
    verifyFactor(f, message("pair", local), proofs[i]),
  );
}

/** Untrusted, content-addressed transport only. Never send a local private key. */
export class StrictRelay {
  constructor(
    private url: string,
    private authorization: string,
  ) {
    const u = new URL(url);
    requireStrict(
      u.origin === url &&
        (u.protocol === "https:" || u.hostname === "127.0.0.1"),
    );
  }
  private async call(path: string, data: unknown) {
    const res = await fetch(this.url + "/v3/" + path, {
      method: "POST",
      redirect: "error",
      headers: {
        authorization: this.authorization,
        "content-type": "application/json",
      },
      body: JSON.stringify(data),
      signal: AbortSignal.timeout(10000),
    });
    requireStrict(res.ok);
    return (await res.json()) as { id: string; value: unknown };
  }
  async readOffline(id: string) {
    digest.parse(id);
    const { value } = await this.call("offline/read", { id });
    requireStrict(hash(value) === id);
    return value;
  }
  async put(
    value:
      | { format: "access.offline.block.1"; jwe: string }
      | Sealed
      | Pin
      | Ticket
      | Proof
      | {
          ticket: Ticket;
          approval: Proof;
          rotation: { next: Pin; sealed: Sealed; proofs: Proof[] };
          committed: number;
          ack: string;
        },
  ) {
    const id = hash(value);
    requireStrict((await this.call("put", { id, value })).id === id);
    return id;
  }
  async read(id: string) {
    digest.parse(id);
    const { value } = await this.call("read", { id });
    requireStrict(hash(value) === id);
    return value;
  }
}

// For the independently installed updater. It owns the monotonic floor and
// installs exactly the verified bytes. There is deliberately no installer here.
export function verifyUpdate(
  local: Pin,
  component: string,
  floor: number,
  bytes: Buffer,
  release: unknown,
) {
  const r = z
    .strictObject({
      component: id,
      version: number,
      artifactHash: digest,
      signature: binary.max(100),
    })
    .parse(release);
  const scope = checkedPin(local).policy.scope;
  requireStrict(
    Number.isSafeInteger(floor) &&
      floor >= 0 &&
      r.component === component &&
      r.version > floor &&
      r.artifactHash === enc(sha(bytes)),
  );
  signature(
    scope.updateKey,
    message("software", [scope, component, r.version, r.artifactHash]),
    r.signature,
  );
  return r.version;
}
