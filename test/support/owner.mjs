// Public deterministic SOFTWARE test keys only. Never use outside fixtures.
import { createECDH, createPrivateKey, sign } from "node:crypto";
import { InstalledFido, sealLocal } from "@handrail/access/workstation";
import {
  enc,
  sha,
  message,
  rp,
  hash,
  pin,
  canonical,
} from "@handrail/access/strict";

export function key(label) {
  const e = createECDH("prime256v1"),
    d = sha("test-only/" + label);
  e.setPrivateKey(d);
  const b = e.getPublicKey();
  const secret = createPrivateKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: enc(b.subarray(1, 33)),
      y: enc(b.subarray(33)),
      d: enc(d),
    },
  });
  return {
    point: enc(b),
    secret,
    d: enc(d),
    sign: (bytes) => enc(sign("sha256", bytes, secret)),
  };
}
export function device(label, kind = "fido") {
  const signing = key(label + "/sign"),
    wrap = key(label + "/wrap");
  const id =
    kind === "phone" ? hash(["phone", signing.point, wrap.point]) : hash(label);
  const f = { kind, id, sign: signing.point, wrap: wrap.point };
  function assertion(
    challenge,
    {
      flags = 5,
      origin = "https://" + rp,
      domain = rp,
      derive = false,
      counter = 0,
    } = {},
  ) {
    const client = Buffer.from(
      JSON.stringify({
        type: "webauthn.get",
        challenge,
        origin,
        crossOrigin: false,
      }),
    );
    const auth = Buffer.concat([
      sha(domain),
      Buffer.from([derive ? 133 : flags, 0, 0, 0, counter]),
      derive
        ? Buffer.from("a16b686d61632d7365637265744101", "hex")
        : Buffer.alloc(0),
    ]);
    return {
      id,
      kind,
      auth: enc(auth),
      client: enc(client),
      signature: signing.sign(Buffer.concat([auth, sha(client)])),
      ...(derive ? { secret: wrap.d } : {}),
    };
  }
  const approve = (body) =>
    kind === "phone"
      ? { id, kind, signature: signing.sign(body) }
      : assertion(enc(sha(body)));
  const usb = new InstalledFido(() => true, "/unused");
  const calls = [];
  usb.usb = (r) => {
    calls.push(r.action);
    if (r.action === "offline")
      return {
        ...assertion(r.challenge, { derive: true }),
        secret: key(label + "/offline").d,
      };
    return r.action === "create"
      ? f
      : assertion(r.challenge, { derive: r.action === "derive" });
  };
  return { f, signing, wrap, assertion, approve, usb, calls };
}
export function fixture() {
  const target = key("target"),
    session = key("session");
  const devices = [device("left"), device("right"), device("mobile", "phone")];
  const policy = {
    v: 3,
    scope: {
      app: "fixture",
      tenant: "company",
      resource: "item",
      audience: "fixture-service",
      target: "independent",
      targetKey: target.point,
      updateKey: key("update").point,
    },
    revision: 1,
    credentialVersion: 1,
    previous: "genesis",
    operations: ["read-log"],
    maxSeconds: 30,
    factors: devices.map((d) => d.f),
  };
  const sealed = sealLocal(policy, Buffer.from("fixture-only"));
  const local = pin(policy, sealed);
  const proofs = devices.map((d) => d.approve(message("pair", local)));
  const intent = {
    requester: "user",
    sessionKey: session.point,
    operation: "read-log",
    seconds: 10,
    payloadHash: enc(sha("example")),
  };
  const pop = (t) => session.sign(message("session", t.request));
  return {
    devices,
    target,
    session,
    policy,
    sealed,
    local,
    proofs,
    intent,
    pop,
  };
}
export function vector() {
  const { local, policy, sealed, devices, proofs, intent, target, pop } =
    fixture();
  const issued = Math.floor(Date.now() / 1000);
  const request = {
    v: 3,
    mode: "execute",
    scope: policy.scope,
    revision: 1,
    policyHash: hash(policy),
    sealHash: local.sealHash,
    credentialVersion: 1,
    nonce: hash("sample"),
    issued,
    expires: issued + 60,
    intent,
  };
  const ticket = {
    request,
    signature: target.sign(message("challenge", request)),
  };
  const body = message("approve", request);
  const fresh = device("replacement");
  const nextPolicy = {
    ...policy,
    previous: hash(local),
    revision: 2,
    credentialVersion: 2,
    factors: [devices[0].f, fresh.f, devices[2].f],
  };
  const resealed = sealLocal(nextPolicy, Buffer.from("new example")),
    next = pin(nextPolicy, resealed);
  const rotate = {
    ...request,
    nonce: hash("rotate"),
    mode: "rotate",
    intent: { ...intent, operation: "rotate", payloadHash: hash(next) },
  };
  const change = {
    ticket: {
      request: rotate,
      signature: target.sign(message("challenge", rotate)),
    },
    approval: devices[0].approve(message("approve", rotate)),
    rotation: {
      next,
      sealed: resealed,
      proofs: [fresh.approve(message("pair", next))],
    },
    committed: issued,
    ack: target.sign(message("commit", [rotate, issued])),
  };
  const artifactHash = enc(sha("fixture"));
  const release = {
    component: "phone",
    version: 2,
    artifactHash,
    signature: key("update").sign(
      message("software", [policy.scope, "phone", 2, artifactHash]),
    ),
  };
  return {
    release,
    change,
    pinHash: hash(local),
    local,
    sealed,
    proofs,
    ticket,
    sessionProof: pop(ticket),
    approvals: devices.map((d) => d.approve(body)),
    review: canonical([request]),
    approvalBytes: enc(body),
    targetFixtureScalar: target.d,
    phoneSign: devices[2].signing.d,
    phoneWrap: devices[2].wrap.d,
  };
}
if (import.meta.main) console.log(JSON.stringify(vector(), null, 2));
