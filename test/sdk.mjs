import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as browser from "@handrail/access/browser";
import * as wire from "../dist/v2/wire.js";
import { spkiFromCose } from "../dist/v2/cold.js";
import { Access, AccessClient, origin } from "@handrail/access";
import { input } from "../dist/v2/schema.js";
const code = (c) => (e) => (assert.equal(e.code, c, e.stack), true);
const text = (b) => Buffer.from(b).toString();
test("browser bundle is self-contained ESM", () => {
  const seen = new Set();
  const walk = (url) => {
    if (seen.has(url.href)) return;
    seen.add(url.href);
    const source = readFileSync(url, "utf8");
    assert.doesNotMatch(source, /\bBuffer\b|\bprocess\.|require\(|node:/);
    for (const [, spec] of source.matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g)) {
      assert.match(spec, /^\.\//, spec);
      walk(new URL(spec, url));
    }
  };
  walk(new URL("../dist/browser.js", import.meta.url));
  assert.equal(seen.size, 2);
  for (const name of ["registerFidoKey", "assertFidoKey", "onboardVault", "unlockVault", "sealItem",
    "unsealItem", "migrateItem", "downloadRecoveryKit"]) assert.equal(typeof browser[name], "function", name);
});

test("wire format binds every field", async () => {
  assert.equal(wire.canonical({ b: 1, a: ["é\n", null, true], c: undefined }), '{"a":["é\\n",null,true],"b":1}');
  assert.throws(() => wire.canonical({ a: 1.5 }));
  assert.throws(() => wire.canonical([undefined]));
  const pair = await wire.createAgreement(), root = wire.random();
  const record = { kind: "mobile_ecdh", label: "x", publicKey: "a", agreement: pair.agreement };
  const device = { ...record, id: await wire.deviceId(record) };
  const wrap = await wire.wrapRoot("v1", device, root);
  assert.deepEqual(await wire.unwrapRoot("v1", device, wrap, pair.privateKey), root);
  await assert.rejects(wire.unwrapRoot("v2", device, wrap, pair.privateKey));
  await assert.rejects(wire.wrapRoot("v1", { ...device, agreement: (await wire.createAgreement()).agreement }, root),
    code("device_id_mismatch"));
  const meta = { item: "a", version: 1, sensitivity: "critical", label: "l" };
  const sealed = await wire.sealItemBox("v", root, meta, wire.utf8("secret"));
  assert.equal(text(await wire.openItemBox("v", root, sealed)), "secret");
  for (const change of [{ item: "b" }, { version: 2 }, { sensitivity: "protected" }])
    await assert.rejects(wire.openItemBox("v", root, { ...sealed, ...change }));
  await assert.rejects(wire.openItemBox("other", root, sealed));
  assert.match(await wire.pairingCode("v", device.id), /^([A-Z2-9]{4}-){2}[A-Z2-9]{4}$/);
});
test("client configuration and cold key conversion", () => {
  assert.equal(new Access("a/b", "https://access.example").url, "https://access.example");
  assert.equal(new Access("a/b").url, origin);
  for (const bad of ["http://access.example", "https://u:p@access.example", "https://access.example/x"])
    assert.throws(() => new Access("a/b", bad));
  const id = "00000000-0000-4000-8000-000000000000", secret = "A".repeat(43);
  const env = { HANDRAIL_ACCESS_URL: "https://access.example" };
  assert.equal(AccessClient.fromEnv({ ...env, HANDRAIL_ACCESS_CONSUMER_ID: id, HANDRAIL_ACCESS_CONSUMER_SECRET: secret }).url,
    "https://access.example");
  AccessClient.fromEnv({ ...env, HANDRAIL_ACCESS_CONSUMER_TOKEN: id + "." + secret });
  assert.throws(() => AccessClient.fromEnv(env));
  assert.equal(spkiFromCose(Buffer.concat([Buffer.from("a5010203262001215820", "hex"), Buffer.alloc(32, 1),
    Buffer.from("225820", "hex"), Buffer.alloc(32, 2)]).toString("base64url")).length, 122);
});

test("grant schema validates expiry and rejects extra fields", () => {
  const grant = {
    vaultId: "00000000-0000-4000-8000-000000000000",
    user: "owner",
    item: "gateway",
    audience: "ssh",
    reason: "maintenance",
  };
  assert.equal(input.grant.parse(grant).seconds, 60);
  for (const change of [{ seconds: 301 }, { seconds: 0 }, { actor: "other" }])
    assert.equal(input.grant.safeParse({ ...grant, ...change }).success, false);
});
