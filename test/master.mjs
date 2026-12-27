import test from "node:test";
import assert from "node:assert/strict";
import { AccessClient } from "@handrail/access";
import {
  assertFidoKey,
  registerFidoKey,
  onboardVault,
  registerMaster,
  downloadMasterEscrow,
} from "@handrail/access/browser";
import * as wire from "../dist/v2/wire.js";

const url = "https://access.example";
const ceremony = {
  rpId: wire.brokerHost,
  ticket: wire.token(),
  expiresAt: new Date(Date.now() + 600000).toISOString(),
};
const token = "00000000-0000-4000-8000-000000000000." + wire.token();

test("AccessClient.master.status and begin use server authentication", async (t) => {
  const client = new AccessClient({ url, consumerToken: token });
  const calls = [];
  t.mock.method(globalThis, "fetch", async (path, init) => {
    calls.push(path);
    assert.equal(init.headers.authorization, "Bearer " + token);
    assert.equal(init.method, "POST");
    assert.deepEqual(JSON.parse(init.body), {});
    return Response.json(
      path.endsWith("status") ? { registered: false, id: null } : ceremony,
    );
  });
  assert.deepEqual(await client.master.status(), {
    registered: false,
    id: null,
  });
  assert.deepEqual(await client.master.begin(), ceremony);
  assert.deepEqual(calls, [
    url + "/v2/master/status",
    url + "/v2/master/ceremony/begin",
  ]);
});

function globalFixture(t, name, value) {
  const old = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { configurable: true, value });
  t.after(() => {
    if (old) Object.defineProperty(globalThis, name, old);
    else delete globalThis[name];
  });
}

async function browser(t) {
  const state = {
    credentialId: wire.random(),
    secret: wire.random(),
    prf: true,
  };
  const key = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const spki = await crypto.subtle.exportKey("spki", key.publicKey);
  globalFixture(t, "isSecureContext", true);
  globalFixture(t, "PublicKeyCredential", class {});
  globalFixture(t, "navigator", {
    credentials: {
      async create({ publicKey }) {
        state.create = publicKey;
        return {
          rawId: state.credentialId.buffer,
          response: {
            getPublicKey: () => spki,
            ...(state.transports && { getTransports: () => state.transports }),
          },
          getClientExtensionResults: () => ({ prf: { enabled: state.prf } }),
        };
      },
      async get({ publicKey }) {
        state.assertion = publicKey;
        return {
          rawId: state.credentialId.buffer,
          response: {
            signature: wire.random(),
            authenticatorData: wire.random(),
            clientDataJSON: wire.random(),
          },
          getClientExtensionResults: () => ({
            prf: { results: { first: state.secret.slice().buffer } },
          }),
        };
      },
    },
  });
  t.mock.method(globalThis, "fetch", async (path, init) => {
    if (state.onboard) {
      if (path === url + "/v2/ceremonies/status")
        return Response.json(state.onboard);
      assert.equal(path, url + "/v2/ceremonies/finish");
      state.sent = JSON.parse(init.body);
      return Response.json({
        vault: state.onboard.vault,
        receipt: wire.token(),
      });
    }
    assert.equal(path, url + "/v2/master/ceremony/finish");
    assert.equal(init.credentials, "omit");
    assert.deepEqual(init.headers, { "content-type": "application/json" });
    state.sent = JSON.parse(init.body);
    if (state.locked)
      return Response.json(
        { error: "master_already_registered" },
        { status: 409 },
      );
    return Response.json({
      registered: true,
      id: state.wrongId ? wire.token() : await wire.deviceId(state.sent.device),
    });
  });
  return state;
}

const daily = { ...ceremony, vault: { devices: [], candidates: [] } };

test("everyday registration requests a security key and accepts physical or unreported transports", async (t) => {
  const state = await browser(t);
  for (const transports of [
    undefined,
    [],
    ["usb"],
    ["nfc"],
    ["usb", "hybrid"],
  ]) {
    state.transports = transports;
    const key = await registerFidoKey(daily, { label: "Hardware key 1" });
    assert.equal(key.device.credentialId, wire.encode(state.credentialId));
    assert.deepEqual(state.create.hints, ["security-key"]);
    assert.deepEqual(state.create.authenticatorSelection, {
      authenticatorAttachment: "cross-platform",
      userVerification: "required",
      residentKey: "discouraged",
    });
  }
});

test("registration refuses reported transports without USB or NFC", async (t) => {
  const state = await browser(t);
  for (const transports of [
    ["internal"],
    ["hybrid"],
    ["internal", "hybrid"],
    ["ble"],
  ]) {
    state.transports = transports;
    await assert.rejects(registerFidoKey(daily, { label: "Hardware key 1" }), {
      name: "AccessError",
      code: "hardware_key_required",
      status: 400,
    });
  }
});

test("assertion requests a security key and retains every enrolled ID with USB and NFC", async (t) => {
  const state = await browser(t);
  const ids = [wire.token(), wire.encode(state.credentialId), wire.token()];
  await assertFidoKey({
    rpId: ceremony.rpId,
    challenge: wire.token(),
    credentialIds: ids,
  });
  assert.deepEqual(state.assertion.hints, ["security-key"]);
  assert.deepEqual(
    state.assertion.allowCredentials,
    ids.map((id) => ({
      type: "public-key",
      id: wire.decode(id),
      transports: ["usb", "nfc"],
    })),
  );
});

test("resident master uses UV, signs the ticket and downloads only the sealed backup", async (t) => {
  const state = await browser(t);
  const result = await registerMaster(ceremony, { url });
  const { device, id, credential, keyBox } = result;
  assert.equal(result.registered, true);
  assert.equal(device.kind, "master_escrow");
  assert.equal(device.label, "Cold-storage master FIDO2 key");
  assert.equal(state.create.rp.id, ceremony.rpId);
  assert.deepEqual(state.create.authenticatorSelection, {
    authenticatorAttachment: "cross-platform",
    userVerification: "required",
    residentKey: "required",
  });
  assert.equal(state.assertion.userVerification, "required");
  assert.deepEqual(state.assertion.allowCredentials, [
    { type: "public-key", id: state.credentialId, transports: ["usb", "nfc"] },
  ]);
  assert.deepEqual(
    state.assertion.extensions.prf.eval.first,
    await wire.prfInput(),
  );
  assert.equal(
    wire.encode(state.assertion.challenge),
    await wire.challengeOf("master", ceremony.ticket, id, {
      op: "join",
      device,
    }),
  );
  assert.deepEqual(Object.keys(state.sent).sort(), [
    "device",
    "keyBox",
    "proof",
    "ticket",
  ]);
  assert.equal(state.sent.ticket, ceremony.ticket);
  assert.equal(state.sent.keyBox, keyBox);
  assert.deepEqual(state.sent.device, device);
  assert.deepEqual(credential, {
    credentialId: wire.encode(state.credentialId),
    label: device.label,
    publicKey: device.publicKey,
  });
  const opened = await wire.openAgreement(
    await wire.prfKey(state.secret),
    { ...device, id },
    keyBox,
  );
  assert.equal(opened.extractable, false);
  let blob,
    clicked = false;
  const anchor = {
    click() {
      clicked = true;
    },
  };
  globalFixture(t, "document", {
    createElement(tag) {
      assert.equal(tag, "a");
      return anchor;
    },
  });
  t.mock.method(URL, "createObjectURL", (value) => {
    blob = value;
    return "blob:fixture";
  });
  t.mock.method(globalThis, "setTimeout", () => {});
  downloadMasterEscrow(result);
  assert.ok(clicked);
  assert.equal(anchor.download, "master.escrow.json");
  assert.deepEqual(JSON.parse(await blob.text()), {
    device,
    id,
    keyBox,
    credential,
  });
});

test("master refuses an untrusted RP before prompting and requires PRF", async (t) => {
  const state = await browser(t);
  await assert.rejects(
    registerMaster({ ...ceremony, rpId: "other.example" }, { url }),
    { code: "rp_mismatch" },
  );
  assert.equal(state.create, undefined);
  state.prf = false;
  await assert.rejects(registerMaster(ceremony, { url }), {
    code: "prf_unsupported",
  });
  assert.equal(state.sent, undefined);
});

test("master propagates the permanent lock and refuses a mismatched response", async (t) => {
  const state = await browser(t);
  state.locked = true;
  await assert.rejects(registerMaster(ceremony, { url, label: "Cold key" }), {
    status: 409,
    code: "master_already_registered",
  });
  assert.equal(state.sent.device.label, "Cold key");
  state.locked = false;
  state.wrongId = true;
  await assert.rejects(registerMaster(ceremony, { url }), {
    code: "invalid_response",
  });
});

test("everyday onboarding ignores escrow metadata and only wraps to the key and confirmed phone", async (t) => {
  const state = await browser(t);
  const agreement = await wire.createAgreement();
  const record = {
    kind: "mobile_ecdh",
    label: "Phone",
    publicKey: "fixture",
    agreement: agreement.agreement,
  };
  const phone = { ...record, id: await wire.deviceId(record) };
  const cold = { kind: "master_escrow", id: wire.token() };
  state.onboard = {
    ...ceremony,
    operation: "onboard",
    master: cold,
    vault: { id: crypto.randomUUID(), devices: [], candidates: [cold, phone] },
  };
  const result = await onboardVault(state.onboard, {
    url,
    label: "Daily",
    masterId: cold.id,
    confirmDevice: (d) => {
      assert.equal(d.id, phone.id);
      return true;
    },
  });
  const { actor, action } = state.sent;
  assert.deepEqual(
    action.wraps.map((w) => w.device),
    [actor, phone.id],
  );
  assert.equal(action.device.kind, "fido2_prf");
  assert.equal(
    state.create.authenticatorSelection.userVerification,
    "required",
  );
  result.unlocked.lock();
});
