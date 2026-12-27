// @handrail/access/browser. Runs in a page on an allowed related origin.
// No Node or package imports. PRF output and vault roots never leave this module.
import {
  AccessError,
  baseUrl,
  brokerHost,
  canonical,
  challengeOf,
  createAgreement,
  decode,
  deviceId,
  encode,
  ensure,
  openAgreement,
  openItemBox,
  pairingCode,
  post,
  prfInput,
  prfKey,
  random,
  sealGrant,
  sealItemBox,
  unwrapRoot,
  utf8,
  wrapRoot,
  type Action,
  type Bytes,
  type Ceremony,
  type DeviceKeys,
  type DeviceRecord,
  type FinishResult,
  type ItemMetadata,
  type MasterCeremony,
  type MasterRegistration,
  type MasterStatus,
  type Proof,
  type PublicDevice,
  type RecoveryKit,
  type SealedItem,
  type Sensitivity,
  type VaultSummary,
} from "./v2/wire.js";
export { AccessError, pairingCode } from "./v2/wire.js";
export type {
  Ceremony,
  ItemMetadata,
  MasterCeremony,
  MasterRegistration,
  MasterStatus,
  PublicDevice,
  RecoveryKit,
  Sensitivity,
  VaultSummary,
} from "./v2/wire.js";

export type Options = {
  /**
   * Handrail Access origin, from your page's own configuration. Defaults to
   * production. Never take it from a response or point it at a relay: whoever
   * answers these calls could substitute a vault root.
   */
  url?: string;
  /** Relying party. Defaults to production. A ceremony that differs is refused. */
  rpId?: string;
  /** @deprecated Ignored. New vaults never have a master recipient. */
  masterId?: string;
};
/**
 * For a joining phone, a person must compare `code` with the phone's screen.
 * For `confirmExisting`, ask "Did you set up this device?" instead. A security
 * key has no screen, and whoever enrolled it chose its label.
 */
export type ConfirmDevice = (
  device: PublicDevice,
  code: string,
) => boolean | Promise<boolean>;
export type Outcome = {
  /** Send this to your backend, which verifies it with `ceremonies.verify`. */
  receipt: string;
  head: string;
  vault: VaultSummary;
};
export type ItemInput = {
  item: string;
  value: string | Uint8Array;
  sensitivity: Sensitivity;
  label?: string;
  /** Next version. Defaults to 1 for new items. */
  version?: number;
};
type Assertion = { credentialId: string; proof: Proof; prf: CryptoKey };

export function isSupported() {
  return (
    typeof PublicKeyCredential !== "undefined" &&
    globalThis.isSecureContext &&
    !!globalThis.crypto?.subtle
  );
}
const expect = (c: Ceremony, ...ops: Ceremony["operation"][]) =>
  ensure(ops.includes(c.operation), "operation_mismatch", 400);
async function send(c: Ceremony, o: Options, path: string, body: object) {
  const rpId = o.rpId ?? brokerHost;
  ensure(c.rpId === rpId, "rp_mismatch");
  return post<any>(baseUrl(o.url ?? "https://" + rpId), "ceremonies/" + path, {
    ticket: c.ticket,
    ...body,
  });
}
const toBytes = (v: string | Uint8Array): Bytes =>
  typeof v === "string" ? utf8(v) : new Uint8Array(v);
const outcome = (r: FinishResult): Outcome => ({
  receipt: r.receipt!,
  head: r.head,
  vault: r.vault,
});

/** Reload a ceremony from the broker, which must describe the same vault. */
export async function refreshCeremony(c: Ceremony, o: Options = {}) {
  const fresh: Ceremony = await send(c, o, "status", {});
  // Pairing codes depend on the vault ID, so a false one could force a match.
  ensure(
    fresh.vault.id === c.vault.id && fresh.operation === c.operation,
    "ceremony_mismatch",
  );
  return fresh;
}

/** Resolve once a phone or spare key has joined, for showing its pairing code. */
export async function waitForDevice(
  ceremony: Ceremony,
  o: Options & {
    kind?: PublicDevice["kind"];
    signal?: AbortSignal;
    intervalMs?: number;
  } = {},
) {
  for (;;) {
    o.signal?.throwIfAborted();
    const c = await refreshCeremony(ceremony, o);
    const found = c.vault.candidates.find((d) => !o.kind || d.kind === o.kind);
    if (found)
      return {
        ceremony: c,
        device: found,
        code: await pairingCode(c.vault.id, found.id),
      };
    await new Promise((r) => setTimeout(r, o.intervalMs ?? 2000));
  }
}

export type PendingFidoKey = {
  readonly device: DeviceRecord;
  readonly id: string;
  sealTo(prf: CryptoKey): Promise<string>;
};
/** Create a hardware credential. It is unusable until a ceremony admits it. */
export async function registerFidoKey(
  ceremony: Ceremony,
  o: { label: string; userName?: string },
): Promise<PendingFidoKey> {
  ensure(isSupported(), "webauthn_unavailable", 400);
  const known = [...ceremony.vault.devices, ...ceremony.vault.candidates];
  const { credentialId, publicKey } = await createFidoCredential(
    ceremony.rpId,
    o.userName ?? o.label,
    known,
    "discouraged",
  );
  const pair = await createAgreement();
  const device: DeviceRecord = {
    kind: "fido2_prf",
    label: o.label,
    publicKey,
    agreement: pair.agreement,
    credentialId,
  };
  return {
    device,
    id: await deviceId(device),
    sealTo: (prf) => pair.sealTo(prf, credentialId),
  };
}

// WebAuthn Level 3 hints are absent from the current DOM declarations.
type SecurityKeyHint = { hints: ["security-key"] };

async function createFidoCredential(
  rpId: string,
  name: string,
  known: PublicDevice[],
  residentKey: "required" | "discouraged",
) {
  const publicKey: PublicKeyCredentialCreationOptions & SecurityKeyHint = {
    hints: ["security-key"],
    rp: { id: rpId, name: "Handrail Access" },
    user: { id: random(), name, displayName: name },
    // No attestation is used. The next assertion signs the server's ticket.
    challenge: random(),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: {
      authenticatorAttachment: "cross-platform",
      userVerification: "required",
      residentKey,
    },
    excludeCredentials: known
      .filter((d) => d.credentialId)
      .map((d) => ({
        type: "public-key" as const,
        id: decode(d.credentialId!),
      })),
    extensions: { prf: {} },
  };
  const credential = (await navigator.credentials.create({
    publicKey,
  })) as PublicKeyCredential | null;
  ensure(credential, "cancelled", 400);
  ensure(
    credential.getClientExtensionResults().prf?.enabled,
    "prf_unsupported",
    400,
  );
  const response = credential.response as AuthenticatorAttestationResponse;
  const transports = response.getTransports?.() ?? [];
  ensure(
    transports.length === 0 ||
      transports.some((t) => t === "usb" || t === "nfc"),
    "hardware_key_required",
    400,
  );
  const spki = response.getPublicKey();
  ensure(spki, "unsupported_key", 400);
  return { credentialId: encode(credential.rawId), publicKey: encode(spki) };
}

/** Register the single v2 escrow master. Only the short-lived ticket enters the page. */
export async function registerMaster(
  ceremony: MasterCeremony,
  options: Options & { label?: string } = {},
): Promise<MasterRegistration> {
  ensure(isSupported(), "webauthn_unavailable", 400);
  const rpId = options.rpId ?? brokerHost;
  ensure(ceremony.rpId === rpId, "rp_mismatch");
  const url = baseUrl(options.url ?? "https://" + rpId);
  const label = options.label ?? "Cold-storage master FIDO2 key";
  ensure(
    label.length > 0 &&
      label.length <= 200 &&
      !label.includes("\0") &&
      label.isWellFormed(),
    "invalid_label",
    400,
  );
  const { credentialId, publicKey } = await createFidoCredential(
    rpId,
    label,
    [],
    "required",
  );
  const credential = { credentialId, publicKey, label };
  const pair = await createAgreement();
  const device: DeviceRecord = {
    kind: "master_escrow",
    ...credential,
    agreement: pair.agreement,
  };
  const id = await deviceId(device);
  const { ticket } = ceremony;
  const challenge = await challengeOf("master", ticket, id, {
    op: "join",
    device,
  });
  const assertion = await assertFidoKey({
    rpId,
    challenge,
    credentialIds: [credentialId],
  });
  ensure(assertion.credentialId === credentialId, "credential_mismatch");
  const keyBox = await pair.sealTo(assertion.prf, credentialId);
  // The broker cannot replace a master. Test the sealed key before committing.
  await openAgreement(assertion.prf, { ...device, id }, keyBox);
  const result = await post<MasterStatus>(url, "master/ceremony/finish", {
    ticket,
    device,
    proof: assertion.proof,
    keyBox,
  });
  ensure(
    result?.registered === true && result.id === id,
    "invalid_response",
    502,
  );
  return { registered: true, id, device, keyBox, credential };
}

export function downloadMasterEscrow(
  { id, device, keyBox, credential }: MasterRegistration,
  filename = "master.escrow.json",
) {
  downloadJson({ id, device, keyBox, credential }, filename);
}

/**
 * Sign a challenge and evaluate the PRF in one touch. The PRF secret is
 * returned only as a non-extractable CryptoKey.
 */
export async function assertFidoKey(o: {
  rpId: string;
  challenge: string;
  credentialIds: string[];
}): Promise<Assertion> {
  ensure(isSupported(), "webauthn_unavailable", 400);
  const publicKey: PublicKeyCredentialRequestOptions & SecurityKeyHint = {
    hints: ["security-key"],
    rpId: o.rpId,
    challenge: decode(o.challenge),
    userVerification: "required",
    allowCredentials: o.credentialIds.map<PublicKeyCredentialDescriptor>(
      (id) => ({
        type: "public-key",
        id: decode(id),
        transports: ["usb", "nfc"],
      }),
    ),
    extensions: { prf: { eval: { first: await prfInput() } } },
  };
  const credential = (await navigator.credentials.get({
    publicKey,
  })) as PublicKeyCredential | null;
  ensure(credential, "cancelled", 400);
  const first = credential.getClientExtensionResults().prf?.results?.first;
  ensure(first, "prf_unavailable", 400);
  const r = credential.response as AuthenticatorAssertionResponse;
  return {
    credentialId: encode(credential.rawId),
    proof: {
      signature: encode(r.signature),
      authenticatorData: encode(r.authenticatorData),
      clientDataJSON: encode(r.clientDataJSON),
    },
    prf: await prfKey(
      ArrayBuffer.isView(first)
        ? new Uint8Array(
            first.buffer as ArrayBuffer,
            first.byteOffset,
            first.byteLength,
          )
        : new Uint8Array(first),
    ),
  };
}

/** Prove a brand new key and submit its sealed agreement key in one touch. */
async function introduce(
  c: Ceremony,
  o: Options,
  key: PendingFidoKey,
  action: Action,
) {
  const { proof, prf } = await assertFidoKey({
    rpId: c.rpId,
    challenge: await challengeOf(c.vault.id, c.ticket, key.id, action),
    credentialIds: [key.device.credentialId!],
  });
  return (await send(c, o, "finish", {
    actor: key.id,
    action,
    proof,
    keyBox: await key.sealTo(prf),
  })) as FinishResult;
}
async function prove(
  c: Ceremony,
  o: Options,
  device: PublicDevice,
  action: Action,
  unlockStep = false,
) {
  const { proof, prf } = await assertFidoKey({
    rpId: c.rpId,
    challenge: await challengeOf(
      c.vault.id,
      c.ticket,
      device.id,
      action,
      unlockStep,
    ),
    credentialIds: [device.credentialId!],
  });
  const result: FinishResult = await send(c, o, "finish", {
    actor: device.id,
    action,
    proof,
  });
  return { result, prf };
}
async function rootFrom(
  vaultId: string,
  device: PublicDevice,
  prf: CryptoKey,
  keys: DeviceKeys | undefined,
) {
  ensure(keys?.keyBox, "invalid_response", 502);
  return unwrapRoot(
    vaultId,
    device,
    keys.wrap,
    await openAgreement(prf, device, keys.keyBox),
  );
}
function fidoDevice(c: Ceremony, id?: string) {
  const list = c.vault.devices.filter((d) => d.kind === "fido2_prf");
  const device = id ? list.find((d) => d.id === id) : list[0];
  ensure(device, "no_security_key", 409);
  ensure(id || list.length === 1, "choose_security_key", 409);
  return device;
}

/** An unlocked vault. Holds the root in memory until `lock()`. */
export class UnlockedVault {
  #root: Bytes | null;
  readonly #options: Options;
  constructor(
    readonly vaultId: string,
    readonly device: PublicDevice,
    root: Bytes,
    options: Options,
  ) {
    this.#root = root;
    this.#options = options;
  }
  get locked() {
    return this.#root === null;
  }
  lock() {
    this.#root?.fill(0);
    this.#root = null;
  }
  #open(c: Ceremony) {
    ensure(this.#root, "vault_locked", 409);
    ensure(c.vault.id === this.vaultId, "vault_mismatch", 400);
    return this.#root;
  }
  async #finish(c: Ceremony, action: Action) {
    this.#open(c);
    return (await prove(c, this.#options, this.device, action)).result;
  }
  async #seal(c: Ceremony, i: ItemInput, version: number) {
    const plain = toBytes(i.value);
    try {
      return await sealItemBox(
        this.vaultId,
        this.#open(c),
        {
          item: i.item,
          version: i.version ?? version,
          sensitivity: i.sensitivity,
          label: i.label ?? "",
        },
        plain,
      );
    } finally {
      plain.fill(0);
    }
  }
  /** Put a new item, or write `version` with an `update` ceremony. One touch. */
  async sealItem(c: Ceremony, i: ItemInput) {
    expect(c, "put", "update");
    ensure(c.operation === "put" || i.version, "version_required", 400);
    const sealed = await this.#seal(c, i, 1);
    const r = await this.#finish(c, {
      op: c.operation as "put" | "update",
      ...sealed,
    });
    return { ...outcome(r), item: r.items![0] };
  }
  /** Seal many local values under one approval. All of them commit, or none. */
  async migrateItems(c: Ceremony, inputs: ItemInput[]) {
    expect(c, "migrate");
    const items: SealedItem[] = [];
    for (const i of inputs) items.push(await this.#seal(c, i, 1));
    const r = await this.#finish(c, { op: "migrate", items });
    return { ...outcome(r), items: r.items! };
  }
  /** Read one item. Every read needs its own touch and audit entry. */
  async unsealItem(c: Ceremony, item: string, version?: number) {
    expect(c, "get");
    const r = await this.#finish(c, {
      op: "get",
      item,
      ...(version ? { version } : {}),
    });
    ensure(r.item?.item === item, "invalid_response", 502);
    return {
      ...outcome(r),
      metadata: metadataOf(r.item),
      value: await openItemBox(this.vaultId, this.#open(c), r.item),
    };
  }
  async #candidate(c: Ceremony, id: string, confirm: ConfirmDevice) {
    const device = c.vault.candidates.find((d) => d.id === id);
    ensure(device, "candidate_not_found", 409);
    ensure(
      device.kind === "fido2_prf" || device.kind === "mobile_ecdh",
      "invalid_device",
    );
    ensure((await deviceId(device)) === id, "device_id_mismatch");
    ensure(
      await confirm(device, await pairingCode(this.vaultId, id)),
      "device_not_confirmed",
    );
    return wrapRoot(this.vaultId, device, this.#open(c));
  }
  /** Admit a joined key or phone after a person compares its pairing code. */
  async enrollDevice(c: Ceremony, id: string, confirm: ConfirmDevice) {
    expect(c, "enroll");
    const wrap = await this.#candidate(c, id, confirm);
    return outcome(await this.#finish(c, { op: "enroll", wrap }));
  }
  async replaceDevice(
    c: Ceremony,
    target: string,
    id: string,
    confirm: ConfirmDevice,
  ) {
    expect(c, "replace");
    const wrap = await this.#candidate(c, id, confirm);
    return outcome(await this.#finish(c, { op: "replace", target, wrap }));
  }
}
const metadataOf = ({ box, ...m }: SealedItem) => m;

/**
 * Wrap the new root to this everyday key and at most one confirmed phone.
 * With no phone, finish pairing via enrollDevice before writing items.
 */
export async function onboardVault(
  ceremony: Ceremony,
  o: Options & {
    label: string;
    userName?: string;
    /** Compare the pairing code on the joined phone. */
    confirmDevice?: ConfirmDevice;
  },
) {
  expect(ceremony, "onboard");
  // Keys come from the broker, not from the backend's copy of the ceremony.
  const c = await refreshCeremony(ceremony, o);
  const others: PublicDevice[] = [];
  if (o.confirmDevice)
    for (const d of c.vault.candidates) {
      if (d.kind !== "mobile_ecdh") continue;
      ensure((await deviceId(d)) === d.id, "device_id_mismatch");
      if (await o.confirmDevice(d, await pairingCode(c.vault.id, d.id)))
        others.push(d);
    }
  ensure(others.length <= 1, "invalid_recipients", 400);
  const key = await registerFidoKey(c, o);
  const self: PublicDevice = { ...key.device, id: key.id };
  const root = random();
  try {
    const wraps = [];
    for (const d of [self, ...others])
      wraps.push(await wrapRoot(c.vault.id, d, root));
    const r = await introduce(c, o, key, {
      op: "onboard",
      device: key.device,
      wraps,
    });
    return {
      ...outcome(r),
      unlocked: new UnlockedVault(c.vault.id, self, root.slice(), o),
    };
  } finally {
    root.fill(0);
  }
}

/**
 * Introduce the everyday or replacement security key. An existing device must still admit it.
 * If the vault already has devices, the person must recognize every one, so
 * they never join a vault that someone else set up first.
 */
export async function joinWithFidoKey(
  ceremony: Ceremony,
  o: Options & {
    label: string;
    userName?: string;
    confirmExisting?: ConfirmDevice;
  },
) {
  expect(ceremony, "join");
  const c = await refreshCeremony(ceremony, o);
  for (const d of c.vault.devices)
    ensure(
      await o.confirmExisting?.(d, await pairingCode(c.vault.id, d.id)),
      "existing_device_not_confirmed",
    );
  const key = await registerFidoKey(c, o);
  const r = await introduce(c, o, key, { op: "join", device: key.device });
  return {
    ...outcome(r),
    id: key.id,
    code: await pairingCode(c.vault.id, key.id),
  };
}

/**
 * Unlock with an enrolled security key. Accepts an `unlock` ceremony, or the
 * put, update, migrate, enroll or replace ceremony you are about to finish.
 */
export async function unlockVault(
  c: Ceremony,
  o: Options & { deviceId?: string } = {},
) {
  expect(c, "unlock", "put", "update", "migrate", "enroll", "replace");
  const device = fidoDevice(c, o.deviceId);
  const { result, prf } = await prove(
    c,
    o,
    device,
    { op: "unlock" },
    c.operation !== "unlock",
  );
  return new UnlockedVault(
    c.vault.id,
    device,
    await rootFrom(c.vault.id, device, prf, result.keys),
    o,
  );
}
type KeyOptions = Options & { deviceId?: string; vault?: UnlockedVault };
async function using<T>(
  c: Ceremony,
  o: KeyOptions,
  fn: (v: UnlockedVault) => Promise<T>,
) {
  if (o.vault) return fn(o.vault);
  const v = await unlockVault(c, o);
  try {
    return await fn(v);
  } finally {
    v.lock();
  }
}
/** Pass `vault` to reuse an unlocked vault and save a touch. */
export const sealItem = (c: Ceremony, i: ItemInput, o: KeyOptions = {}) =>
  using(c, o, (v) => v.sealItem(c, i));
/** Seal existing plaintext credentials in one all-or-nothing approval. */
export const migrateItem = (
  c: Ceremony,
  items: ItemInput | ItemInput[],
  o: KeyOptions = {},
) => using(c, o, (v) => v.migrateItems(c, [items].flat()));
/** Read one item with a single touch. Zero `value` when finished. */
export async function unsealItem(
  c: Ceremony,
  item: string,
  o: Options & { deviceId?: string; version?: number } = {},
) {
  expect(c, "get");
  const device = fidoDevice(c, o.deviceId);
  const { result: r, prf } = await prove(c, o, device, {
    op: "get",
    item,
    ...(o.version ? { version: o.version } : {}),
  });
  ensure(r.item?.item === item, "invalid_response", 502);
  const root = await rootFrom(c.vault.id, device, prf, r.keys);
  try {
    return {
      ...outcome(r),
      metadata: metadataOf(r.item) as Omit<ItemMetadata, "sealedAt">,
      value: await openItemBox(c.vault.id, root, r.item),
    };
  } finally {
    root.fill(0);
  }
}
export async function revokeDevice(
  c: Ceremony,
  target: string,
  o: Options & { deviceId?: string } = {},
) {
  expect(c, "revoke");
  const { result } = await prove(c, o, fidoDevice(c, o.deviceId), {
    op: "revoke",
    target,
  });
  return outcome(result);
}
/**
 * Approve one request after showing `ceremony.grant` to the person. Two
 * touches. `token` is a one-use secret for the requesting backend only.
 */
export async function approveGrant(
  c: Ceremony,
  o: Options & { deviceId?: string } = {},
) {
  expect(c, "grant");
  const g = c.grant!;
  // What the person reviewed must be what the broker holds.
  ensure(
    canonical((await refreshCeremony(c, o)).grant) === canonical(g),
    "grant_mismatch",
  );
  const device = fidoDevice(c, o.deviceId);
  const { result, prf } = await prove(c, o, device, { op: "unlock" }, true);
  ensure(
    result.item?.item === g.item && result.item.version === g.version,
    "invalid_response",
    502,
  );
  const root = await rootFrom(c.vault.id, device, prf, result.keys);
  let value: Bytes | undefined;
  try {
    value = await openItemBox(c.vault.id, root, result.item);
    const { secret, hash, box } = await sealGrant(c.vault.id, g, value);
    const { id: grant, item, version, audience, seconds } = g;
    const done = await prove(c, o, device, {
      op: "grant",
      grant,
      item,
      version,
      audience,
      seconds,
      hash,
      box,
    });
    return { ...outcome(done.result), token: grant + "." + secret };
  } finally {
    root.fill(0);
    value?.fill(0);
  }
}
/** Export hardware-wrapped keys and ciphertext. The kit holds no plaintext. */
export async function exportRecoveryKit(
  c: Ceremony,
  o: Options & { deviceId?: string } = {},
) {
  expect(c, "export");
  const { result } = await prove(c, o, fidoDevice(c, o.deviceId), {
    op: "export",
  });
  ensure(result.kit, "invalid_response", 502);
  return { ...outcome(result), kit: result.kit };
}
/** Export the kit and save it as a file from this page. */
export async function downloadRecoveryKit(
  c: Ceremony,
  o: Options & { deviceId?: string; filename?: string } = {},
) {
  const out = await exportRecoveryKit(c, o);
  downloadJson(
    out.kit,
    o.filename ??
      `handrail-access-${out.kit.vaultId}-${out.kit.head.slice(0, 8)}.json`,
  );
  return out;
}

function downloadJson(value: object, filename: string) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
/** Open one item from a saved kit with a security key it was wrapped to. */
export async function openRecoveryKit(
  kit: RecoveryKit,
  item: string,
  o: { rpId: string; deviceId: string },
) {
  const device = kit.devices.find((d) => d.id === o.deviceId);
  const sealed = kit.items.find((i) => i.item === item);
  ensure(device?.credentialId && sealed, "not_in_kit", 404);
  const { prf } = await assertFidoKey({
    rpId: o.rpId,
    challenge: encode(random()),
    credentialIds: [device.credentialId],
  });
  const root = await rootFrom(kit.vaultId, device, prf, device);
  try {
    return await openItemBox(kit.vaultId, root, sealed);
  } finally {
    root.fill(0);
  }
}
