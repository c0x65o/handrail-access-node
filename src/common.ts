import {
  randomBytes,
  createHash,
  createCipheriv,
  createDecipheriv,
  createECDH,
  hkdfSync,
  createPublicKey,
  verify,
} from "node:crypto";
import { canonicalize } from "json-canonicalize";
import { z } from "zod";
import { verifyAuthenticationResponse } from "@simplewebauthn/server";

export { brokerHost as host } from "./v2/wire.js";
import { brokerHost as host } from "./v2/wire.js";
export const origin = "https://" + host;
export const encode = (b: Uint8Array) => Buffer.from(b).toString("base64url");
export const decode = (s: string) => Buffer.from(s, "base64url");
export const token = () => encode(randomBytes(32));
export const digest = (o: unknown) =>
  createHash("sha256").update(canonicalize(o)).digest("base64url");
export function check(v: unknown): asserts v {
  if (!v) throw new Error("denied");
}
export function seal(key: Buffer, context: string, plain: Buffer) {
  const iv = randomBytes(12),
    c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from("access/v1/" + context));
  return encode(
    Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]),
  );
}
export function open(key: Buffer, context: string, box: string) {
  const b = decode(box),
    c = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12));
  c.setAAD(Buffer.from("access/v1/" + context));
  c.setAuthTag(b.subarray(-16));
  return Buffer.concat([c.update(b.subarray(12, -16)), c.final()]);
}
const name = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/);
const bytes = z
  .string()
  .regex(/^[A-Za-z0-9_-]+$/)
  .min(16)
  .max(4096);
const box = bytes.min(39).max(65536);
export const device = z.strictObject({
  kind: z.enum(["fido", "mobile"]),
  id: bytes,
  publicKey: bytes,
  wrap: box,
  ephemeral: bytes.optional(),
});
export type Device = z.infer<typeof device>;
export const scope = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\/[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/);
export const action = z.discriminatedUnion("op", [
  z.strictObject({ op: z.literal("provision"), master: device, daily: device }),
  z.strictObject({ op: z.literal("put"), item: name, box }),
  z.strictObject({ op: z.literal("read"), item: name }),
  z.strictObject({ op: z.literal("unlock") }),
  z.strictObject({ op: z.literal("audit") }),
  z.strictObject({ op: z.literal("export") }),
  z.strictObject({
    op: z.literal("grant"),
    item: name,
    audience: name,
    hash: bytes,
    box,
    seconds: z.number().int().min(1).max(300),
  }),
  z.strictObject({ op: z.enum(["enroll", "spare", "recover"]), next: device }),
  z.strictObject({ op: z.literal("replace"), target: bytes, next: device }),
  z.strictObject({ op: z.enum(["revoke", "offboard"]), target: bytes }),
]);
export type Action = z.infer<typeof action>;
export type Proof = {
  signature: string;
  authenticatorData?: string;
  clientDataJSON?: string;
};
export const challenge = (
  project: string,
  nonce: string,
  actor: string,
  a: Action,
) => digest(["access/v1", project, nonce, actor, a]);
export async function verifyProof(
  d: Device,
  msg: string,
  proof: Proof,
  counter = 0,
) {
  if (d.kind === "mobile") {
    const key = createPublicKey({
      key: decode(d.publicKey),
      format: "der",
      type: "spki",
    });
    check(
      key.asymmetricKeyDetails?.namedCurve === "prime256v1" &&
        verify("sha256", decode(msg), key, decode(proof.signature)),
    );
    return 0;
  }
  check(proof.authenticatorData && proof.clientDataJSON);
  const result = await verifyAuthenticationResponse({
    expectedChallenge: msg,
    expectedOrigin: origin,
    expectedRPID: host,
    requireUserVerification: true,
    credential: {
      id: d.id,
      publicKey: new Uint8Array(decode(d.publicKey)),
      counter,
    },
    response: {
      id: d.id,
      rawId: d.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        signature: proof.signature,
        clientDataJSON: proof.clientDataJSON,
        authenticatorData: proof.authenticatorData,
      },
    },
  });
  check(
    result.verified &&
      result.authenticationInfo.credentialDeviceType === "singleDevice",
  );
  return result.authenticationInfo.newCounter;
}
export const wrapContext = (project: string, id: string) =>
  project + "/root/" + id;
export function wrapMobile(
  project: string,
  publicKey: string,
  agreement: string,
  root: Buffer,
): Device {
  const id = digest([publicKey, agreement]),
    ec = createECDH("prime256v1");
  const ephemeral = encode(ec.generateKeys());
  const key = Buffer.from(
    hkdfSync(
      "sha256",
      ec.computeSecret(decode(agreement)),
      decode(id),
      "access/mobile/v1",
      32,
    ),
  );
  return {
    kind: "mobile",
    id,
    publicKey,
    ephemeral,
    wrap: seal(key, wrapContext(project, id), root),
  };
}
export type Event = {
  previous: string;
  project: string;
  time: number;
  actor: string;
  operation: string;
  request: string;
  target?: string;
};
export function auditHead(events: Event[]) {
  let head = "";
  for (const e of events) {
    check(e.previous === head);
    head = digest(e);
  }
  return head;
}
