// Shared v2 wire format. WebCrypto only: this module runs unchanged in browsers
// and Node, so it must never import a Node module or a package.
/** Production relying party. SDKs pin it instead of trusting a ceremony's copy. */
export const brokerHost =
  "handrail-access-access.handrail.prod.handrail-daas.com";
export type Bytes = Uint8Array<ArrayBuffer>;
export type Sensitivity = "protected" | "critical";
export type DeviceKind = "fido2_prf" | "mobile_ecdh" | "master_escrow";
/** Public half of a device. `id` commits to every key in it. */
export type DeviceRecord = {
  kind: DeviceKind;
  label: string;
  publicKey: string;
  agreement: string;
  credentialId?: string;
};
export type MasterStatus = { registered: boolean; id: string | null };
export type MasterCeremony = {
  ticket: string;
  rpId: string;
  expiresAt: string;
};
export type MasterRegistration = {
  registered: true;
  id: string;
  device: DeviceRecord;
  keyBox: string;
  credential: { credentialId: string; publicKey: string; label: string };
};
export type PublicDevice = DeviceRecord & { id: string };
export type Wrap = { device: string; ephemeral: string; box: string };
export type SealedItem = {
  item: string;
  version: number;
  sensitivity: Sensitivity;
  label: string;
  box: string;
};
export type ItemMetadata = Omit<SealedItem, "box"> & { sealedAt: string };
export type DeviceKeys = { wrap: Wrap; keyBox?: string };
export type VaultSummary = {
  id: string;
  tenantId: string;
  externalTenantId: string;
  scopeLabel: string;
  name: string;
  status: "not_configured" | "onboarding" | "active";
  escrow: "none" | "pending" | "confirmed";
  devices: PublicDevice[];
  candidates: PublicDevice[];
  head: string;
  sequence: number;
};
export type GrantRequest = {
  id: string;
  item: string;
  version: number;
  audience: string;
  reason: string;
  seconds: number;
};
export type Operation =
  | "onboard"
  | "join"
  | "enroll"
  | "replace"
  | "revoke"
  | "recover"
  | "unlock"
  | "put"
  | "update"
  | "get"
  | "migrate"
  | "grant"
  | "export";
export type Action =
  | { op: "onboard"; device: DeviceRecord; wraps: Wrap[] }
  | { op: "join"; device: DeviceRecord }
  | { op: "enroll" | "recover"; wrap: Wrap }
  | { op: "replace"; target: string; wrap: Wrap }
  | { op: "revoke"; target: string }
  | { op: "unlock" | "export" }
  | ({ op: "put" | "update" } & SealedItem)
  | { op: "get"; item: string; version?: number }
  | { op: "migrate"; items: SealedItem[] }
  | {
      op: "grant";
      grant: string;
      item: string;
      version: number;
      audience: string;
      seconds: number;
      hash: string;
      box: string;
    };
export type Proof = {
  signature: string;
  authenticatorData?: string;
  clientDataJSON?: string;
};
/** Safe to hand to the user's browser or phone. The ticket is a short-lived bearer. */
export type Ceremony = {
  ticket: string;
  operation: Operation;
  expiresAt: string;
  rpId: string;
  vault: VaultSummary;
  master: PublicDevice | null;
  deviceKind?: DeviceKind;
  item?: string;
  grant?: GrantRequest;
};
export type RecoveryKit = {
  format: "handrail-access/v2/recovery";
  tenantId: string;
  externalTenantId: string;
  vaultId: string;
  head: string;
  exportedAt: string;
  devices: (PublicDevice & DeviceKeys)[];
  items: (SealedItem & { sealedAt: string })[];
};
export type FinishResult = {
  receipt?: string;
  head: string;
  keys?: DeviceKeys;
  item?: SealedItem;
  kit?: RecoveryKit;
  items?: ItemMetadata[];
  vault: VaultSummary;
};
export type AuditEvent = {
  vaultId: string;
  sequence: number;
  previous: string;
  time: string;
  consumer: string;
  user: string;
  actor: string;
  operation: string;
  request: string;
  target?: string;
  grant?: string;
  items?: { item: string; version: number }[];
  context?: string;
};

export class AccessError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super("Handrail Access: " + code);
    this.name = "AccessError";
  }
}
export function ensure(
  value: unknown,
  code = "denied",
  status = 403,
): asserts value {
  if (!value) throw new AccessError(status, code);
}

const text = new TextEncoder();
export const utf8 = (s: string): Bytes => text.encode(s) as Bytes;
export function encode(data: Uint8Array | ArrayBuffer): string {
  const b = data instanceof Uint8Array ? data : new Uint8Array(data);
  let s = "";
  for (let i = 0; i < b.length; i += 8192)
    s += String.fromCharCode(...b.subarray(i, i + 8192));
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
export function decode(s: string): Bytes {
  ensure(/^[A-Za-z0-9_-]*$/.test(s), "invalid_encoding", 400);
  const raw = atob(s.replaceAll("-", "+").replaceAll("_", "/"));
  const b = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) b[i] = raw.charCodeAt(i);
  return b;
}
export const random = (n = 32): Bytes =>
  crypto.getRandomValues(new Uint8Array(n));
export const token = () => encode(random());

/** RFC 8785 for the JSON this protocol uses: no floats, no undefined in arrays. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return (
      "{" +
      Object.keys(o)
        .filter((k) => o[k] !== undefined)
        .sort()
        .map((k) => JSON.stringify(k) + ":" + canonical(o[k]))
        .join(",") +
      "}"
    );
  }
  ensure(
    v === null ||
      typeof v === "string" ||
      typeof v === "boolean" ||
      Number.isSafeInteger(v),
    "invalid_value",
    400,
  );
  return JSON.stringify(v);
}
export const sha256 = async (b: Bytes): Promise<Bytes> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", b));
export const digest = async (v: unknown) =>
  encode(await sha256(utf8(canonical(v))));

export const deviceId = (d: DeviceRecord) =>
  digest([
    "access/v2/device",
    d.kind,
    d.publicKey,
    d.agreement,
    d.credentialId ?? "",
  ]);
/** Sixty-bit code a person compares. Bound to the vault, so it cannot be precomputed. */
export async function pairingCode(vaultId: string, id: string) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const code = [
    ...decode(await digest(["access/v2/pairing", vaultId, id])).subarray(0, 12),
  ]
    .map((b) => alphabet[b & 31])
    .join("");
  return code.replace(/(.{4})(?=.)/g, "$1-");
}
/** The nonce is derived from the ticket, so only its holder can request a proof. */
export const nonceOf = (ticket: string, unlock = false) =>
  digest(["access/v2/nonce", ticket, unlock ? "unlock" : "finish"]);
export const challengeOf = async (
  vaultId: string,
  ticket: string,
  actor: string,
  action: Action,
  unlockStep = false,
) =>
  digest([
    "access/v2",
    vaultId,
    await nonceOf(ticket, unlockStep),
    actor,
    action,
  ]);

const hkdfKey = (secret: Bytes) =>
  crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
const aesKey = (secret: CryptoKey, salt: Bytes, info: string) =>
  crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8(info) },
    secret,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
const gcm = (iv: Bytes, context: string) => ({
  name: "AES-GCM",
  iv,
  additionalData: utf8("access/v2/" + context),
});
async function seal(key: CryptoKey, context: string, plain: Bytes) {
  const iv = random(12);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(gcm(iv, context), key, plain),
  );
  const out = new Uint8Array(iv.length + sealed.length);
  out.set(iv);
  out.set(sealed, iv.length);
  return encode(out);
}
async function open(
  key: CryptoKey,
  context: string,
  box: string,
): Promise<Bytes> {
  const b = decode(box);
  return new Uint8Array(
    await crypto.subtle.decrypt(gcm(b.slice(0, 12), context), key, b.slice(12)),
  );
}

const P256 = { name: "ECDH", namedCurve: "P-256" } as const;
const importAgreement = (raw: string) =>
  crypto.subtle.importKey("raw", decode(raw), P256, true, []);
const agree = async (priv: CryptoKey, peer: string): Promise<Bytes> =>
  new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: await importAgreement(peer) },
      priv,
      256,
    ),
  );
async function wrapKey(shared: Bytes, ephemeral: string, agreement: string) {
  const e = decode(ephemeral),
    a = decode(agreement),
    salt = new Uint8Array(e.length + a.length);
  salt.set(e);
  salt.set(a, e.length);
  const key = await aesKey(
    await hkdfKey(shared),
    await sha256(salt),
    "access/v2/wrap",
  );
  shared.fill(0);
  return key;
}
/** Wrap a vault root to one device using only its public record. */
export async function wrapRoot(
  vaultId: string,
  device: PublicDevice,
  root: Bytes,
): Promise<Wrap> {
  ensure((await deviceId(device)) === device.id, "device_id_mismatch");
  const pair = await crypto.subtle.generateKey(P256, false, ["deriveBits"]);
  const ephemeral = encode(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const key = await wrapKey(
    await agree(pair.privateKey, device.agreement),
    ephemeral,
    device.agreement,
  );
  return {
    device: device.id,
    ephemeral,
    box: await seal(key, vaultId + "/root/" + device.id, root),
  };
}
export async function unwrapRoot(
  vaultId: string,
  device: PublicDevice,
  wrap: Wrap,
  agreementKey: CryptoKey,
): Promise<Bytes> {
  ensure(wrap.device === device.id, "device_id_mismatch");
  const key = await wrapKey(
    await agree(agreementKey, wrap.ephemeral),
    wrap.ephemeral,
    device.agreement,
  );
  return open(key, vaultId + "/root/" + device.id, wrap.box);
}

/** PRF input. WebAuthn hashes it again with its own domain separation. */
export const prfInput = () => sha256(utf8("access/v2/prf"));
/** Consumes the PRF bytes and keeps only a non-extractable key. */
export async function prfKey(secret: Bytes) {
  ensure(secret.length === 32, "prf_unavailable");
  const key = await hkdfKey(secret);
  secret.fill(0);
  return key;
}
const keyBoxKey = (prf: CryptoKey, credentialId: string) =>
  aesKey(prf, decode(credentialId), "access/v2/keybox");
/** A PRF secret is symmetric. This gives the security key a public wrapping key. */
export async function createAgreement() {
  const pair = await crypto.subtle.generateKey(P256, true, ["deriveBits"]);
  const agreement = encode(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  return {
    agreement,
    privateKey: pair.privateKey,
    async sealTo(prf: CryptoKey, credentialId: string) {
      const raw = new Uint8Array(
        await crypto.subtle.exportKey("pkcs8", pair.privateKey),
      );
      try {
        return await seal(
          await keyBoxKey(prf, credentialId),
          "keybox/" + agreement,
          raw,
        );
      } finally {
        raw.fill(0);
      }
    },
  };
}
export async function openAgreement(
  prf: CryptoKey,
  device: PublicDevice,
  keyBox: string,
) {
  ensure(device.credentialId, "invalid_device");
  const raw = await open(
    await keyBoxKey(prf, device.credentialId),
    "keybox/" + device.agreement,
    keyBox,
  );
  try {
    return await crypto.subtle.importKey("pkcs8", raw, P256, false, [
      "deriveBits",
    ]);
  } finally {
    raw.fill(0);
  }
}

const itemKey = async (vaultId: string, root: Bytes) =>
  aesKey(await hkdfKey(root), utf8(vaultId), "access/v2/item");
const itemContext = (vaultId: string, i: Omit<SealedItem, "box" | "label">) =>
  [vaultId, "item", i.item, i.version, i.sensitivity].join("/");
export async function sealItemBox(
  vaultId: string,
  root: Bytes,
  meta: Omit<SealedItem, "box">,
  value: Bytes,
): Promise<SealedItem> {
  const { item, version, sensitivity, label } = meta;
  return {
    item,
    version,
    sensitivity,
    label,
    box: await seal(
      await itemKey(vaultId, root),
      itemContext(vaultId, meta),
      value,
    ),
  };
}
export const openItemBox = async (
  vaultId: string,
  root: Bytes,
  sealed: SealedItem,
) =>
  open(await itemKey(vaultId, root), itemContext(vaultId, sealed), sealed.box);

const grantContext = (vaultId: string, g: Omit<GrantRequest, "reason">) =>
  [vaultId, "grant", g.id, g.item, g.version, g.audience].join("/");
const grantKey = async (secret: string, vaultId: string) =>
  aesKey(await hkdfKey(decode(secret)), utf8(vaultId), "access/v2/grant");
/** Presented at redemption. The broker never receives the decrypting secret. */
export const grantProof = (secret: string) =>
  digest(["access/v2/grant", secret]);
export async function sealGrant(
  vaultId: string,
  g: GrantRequest,
  value: Bytes,
) {
  const secret = token();
  return {
    secret,
    hash: await digest(await grantProof(secret)),
    box: await seal(
      await grantKey(secret, vaultId),
      grantContext(vaultId, g),
      value,
    ),
  };
}
export const openGrant = async (
  vaultId: string,
  g: Omit<GrantRequest, "reason">,
  secret: string,
  box: string,
) => open(await grantKey(secret, vaultId), grantContext(vaultId, g), box);

/** Verify a contiguous slice of a vault's hash chain and return its new head. */
export async function verifyAudit(events: AuditEvent[], previous = "") {
  for (const e of events) {
    ensure(e.previous === previous, "audit_chain_broken");
    previous = await digest(e);
  }
  return previous;
}

/** JSON POST shared by the browser and Node clients. */
export async function post<T>(
  base: string,
  path: string,
  body: unknown,
  authorization?: string,
): Promise<T> {
  const res = await fetch(base + "/v2/" + path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(authorization ? { authorization } : {}),
    },
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok)
    throw new AccessError(res.status, String(data.error ?? "unavailable"));
  return data as T;
}
export function baseUrl(url: string) {
  const u = new URL(url);
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (
    !(u.protocol === "https:" || (u.protocol === "http:" && loopback)) ||
    u.username ||
    u.password ||
    u.pathname !== "/" ||
    u.search ||
    u.hash
  )
    throw new Error("Handrail Access URL must be an https origin");
  return u.origin;
}
