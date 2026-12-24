import test from "node:test";
import assert from "node:assert/strict";
import {
  randomBytes,
  generateKeyPairSync,
  sign,
  createHash,
  createECDH,
  hkdfSync,
} from "node:crypto";
import {
  host,
  origin,
  encode,
  decode,
  token,
  wrapContext,
  seal,
  open,
  wrapMobile,
  verifyProof,
} from "@handrail/access";

function fixture() {
  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = pair.publicKey.export({ format: "jwk" });
  const publicKey = encode(
    Buffer.concat([
      Buffer.from("a5010203262001215820", "hex"),
      decode(jwk.x),
      Buffer.from("225820", "hex"),
      decode(jwk.y),
    ]),
  );
  const id = token(),
    key = randomBytes(32);
  return {
    id,
    async wrap(p, r) {
      return {
        kind: "fido",
        id,
        publicKey,
        wrap: seal(key, wrapContext(p, id), r),
      };
    },
    async sign(challenge) {
      const data = Buffer.from(
        JSON.stringify({ challenge, origin, type: "webauthn.get" }),
      );
      const hash = (b) => createHash("sha256").update(b).digest();
      const auth = Buffer.concat([hash(host), Buffer.from([5, 0, 0, 0, 0])]);
      const signature = encode(
        sign("sha256", Buffer.concat([auth, hash(data)]), pair.privateKey),
      );
      return {
        key: Buffer.from(key),
        proof: {
          clientDataJSON: encode(data),
          authenticatorData: encode(auth),
          signature,
        },
      };
    },
  };
}
test("hardware approval and authenticated context", async () => {
  const key = randomBytes(32),
    box = seal(key, "one", Buffer.from("value"));
  assert.throws(() => open(key, "two", box));
  const actor = fixture(),
    d = await actor.wrap("p", key),
    msg = token(),
    { proof } = await actor.sign(msg);
  await verifyProof(d, msg, proof);
  await assert.rejects(verifyProof(d, token(), proof));
  const mobile = generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
    ec = createECDH("prime256v1");
  const m = wrapMobile(
    "p",
    encode(mobile.publicKey.export({ type: "spki", format: "der" })),
    encode(ec.generateKeys()),
    key,
  );
  await verifyProof(m, msg, {
    signature: encode(sign("sha256", decode(msg), mobile.privateKey)),
  });
  const kek = Buffer.from(
    hkdfSync(
      "sha256",
      ec.computeSecret(decode(m.ephemeral)),
      decode(m.id),
      "access/mobile/v1",
      32,
    ),
  );
  assert.deepEqual(open(kek, wrapContext("p", m.id), m.wrap), key);
});
