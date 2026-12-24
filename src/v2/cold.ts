// Offline global master operations for the trusted workstation. Hardware is
// injected, so consumer apps never see the master, its PIN or the bootstrap.
import {
  challengeOf,
  createAgreement,
  deviceId,
  encode,
  ensure,
  openAgreement,
  openItemBox,
  pairingCode,
  post,
  prfKey,
  random,
  unwrapRoot,
  wrapRoot,
  type Action,
  type Bytes,
  type Ceremony,
  type DeviceKeys,
  type DeviceRecord,
  type FinishResult,
  type Proof,
  type PublicDevice,
  type RecoveryKit,
} from "./wire.js";

/** One touch: sign the challenge and return the v2 PRF output. */
export type ColdKey = (
  credentialId: string,
  challenge: string,
) => Promise<{ proof: Proof; prf: Bytes }>;

export async function registerMaster(
  url: string,
  bootstrap: string,
  credential: { credentialId: string; publicKey: string; label: string },
  key: ColdKey,
) {
  const { ticket } = await post<{ ticket: string }>(url, "master/begin", {});
  const pair = await createAgreement();
  const device: DeviceRecord = {
    kind: "master_escrow",
    ...credential,
    agreement: pair.agreement,
  };
  const id = await deviceId(device);
  const { proof, prf } = await key(
    device.credentialId!,
    await challengeOf("master", ticket, id, { op: "join", device }),
  );
  const kek = await prfKey(prf);
  const keyBox = await pair.sealTo(kek, device.credentialId!);
  // Registration is permanent, so prove the sealed key opens first.
  await openAgreement(kek, { ...device, id }, keyBox);
  await post(url, "master/register", {
    bootstrap,
    ticket,
    device,
    proof,
    keyBox,
  });
  return { id, device, keyBox };
}
async function rootOf(
  vaultId: string,
  device: PublicDevice,
  prf: Bytes,
  keys: DeviceKeys,
) {
  ensure(keys.keyBox, "invalid_response", 502);
  return unwrapRoot(
    vaultId,
    device,
    keys.wrap,
    await openAgreement(await prfKey(prf), device, keys.keyBox),
  );
}
/** Admit one joined device and retire every other daily device and open grant. */
export async function recoverVault(
  url: string,
  ticket: string,
  key: ColdKey,
  choose: (
    candidates: { device: PublicDevice; code: string }[],
  ) => Promise<string>,
) {
  const c = await post<Ceremony>(url, "ceremonies/status", { ticket });
  ensure(c.operation === "recover" && c.master, "operation_mismatch", 400);
  const { master, vault } = c;
  const id = await choose(
    await Promise.all(
      vault.candidates.map(async (device) => ({
        device,
        code: await pairingCode(vault.id, device.id),
      })),
    ),
  );
  const next = vault.candidates.find((d) => d.id === id);
  ensure(next, "candidate_not_found", 409);
  const step = async (action: Action, unlockStep: boolean) => {
    const { proof, prf } = await key(
      master.credentialId!,
      await challengeOf(vault.id, ticket, master.id, action, unlockStep),
    );
    const result = await post<FinishResult>(url, "ceremonies/finish", {
      ticket,
      actor: master.id,
      action,
      proof,
    });
    return { prf, result };
  };
  const { prf, result } = await step({ op: "unlock" }, true);
  const root = await rootOf(vault.id, master, prf, result.keys!);
  try {
    const wrap = await wrapRoot(vault.id, next, root);
    const done = await step({ op: "recover", wrap }, false);
    done.prf.fill(0);
    return done.result;
  } finally {
    root.fill(0);
  }
}
/** Decrypt one item from a recovery kit with no network access. */
export async function openKit(
  kit: RecoveryKit,
  item: string,
  key: ColdKey,
  device?: string,
) {
  ensure(kit.format === "handrail-access/v2/recovery", "invalid_kit", 400);
  const d = kit.devices.find((x) =>
    device ? x.id === device : x.kind === "master_escrow",
  );
  const sealed = kit.items.find((x) => x.item === item);
  ensure(d?.credentialId && sealed, "not_in_kit", 404);
  const { prf } = await key(d.credentialId, encode(random()));
  const root = await rootOf(kit.vaultId, d, prf, d);
  try {
    return await openItemBox(kit.vaultId, root, sealed);
  } finally {
    root.fill(0);
  }
}
/** v1 credential files hold a COSE ES256 key. v2 records use P-256 SPKI. */
export function spkiFromCose(cose: string) {
  const b = Buffer.from(cose, "base64url");
  ensure(
    b.length === 77 &&
      b.subarray(0, 10).toString("hex") === "a5010203262001215820" &&
      b.subarray(42, 45).toString("hex") === "225820",
    "unsupported_key",
    400,
  );
  return Buffer.concat([
    Buffer.from(
      "3059301306072a8648ce3d020106082a8648ce3d03010703420004",
      "hex",
    ),
    b.subarray(10, 42),
    b.subarray(45),
  ]).toString("base64url");
}
