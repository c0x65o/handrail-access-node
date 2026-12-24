import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { Worker } from "node:worker_threads";
import { fixture, device, key } from "./support/owner.mjs";
import {
  verifyUpdate,
  message,
  review,
  hash,
  enc,
  sha,
  nonce,
  pin,
  policy,
  owner,
  signature,
  possession,
} from "@handrail/access/strict";
import { StrictTarget, advance } from "@handrail/access/target";
import { sealLocal } from "@handrail/access/workstation";

function setup(t) {
  const w = fixture(),
    dir = mkdtempSync("/tmp/access3-"),
    file = dir + "/state.sqlite";
  const target = new StrictTarget(file, w.target.secret);
  const init = () =>
    target.provision(hash(w.local), w.local, w.sealed, w.proofs);
  init();
  t.after(() => {
    target.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { ...w, db: target, file, init };
}
test("published connector vector verifies across all three alternatives", () => {
  const v = JSON.parse(
    readFileSync(new URL("support/owner.json", import.meta.url)),
  );
  const { ticket: t, local } = v;
  assert.deepEqual(advance(local, v.change), v.change.rotation.next);
  assert.equal(review(local, t, undefined, t.request.issued), v.review);
  assert.equal(enc(message("approve", t.request)), v.approvalBytes);
  signature(
    t.request.intent.sessionKey,
    message("session", t.request),
    v.sessionProof,
  );
  possession(local, local.policy.factors, v.proofs);
  for (const a of v.approvals) owner(local, t, a);
});
test("physical pin, possession and exact recipient set are mandatory", (t) => {
  const w = setup(t),
    p = w.policy,
    f = p.factors;
  assert.deepEqual(w.init(), w.local);
  for (const factors of [
    [f[0], f[0], f[2]],
    f.slice(0, 2),
    [...f, f[1]],
    [...f.slice(0, 2), { ...f[2], wrap: f[0].wrap }],
    [...f.slice(0, 2), device("third").f],
  ])
    assert.throws(() => policy({ ...p, factors }));
  for (const bad of [
    { ...p, v: 2 },
    { ...p, master: "x" },
    { ...p, scope: { ...p.scope, updateKey: p.scope.targetKey } },
  ])
    assert.throws(() => policy(bad));
  assert.throws(() => w.db.provision(nonce(), w.local, w.sealed, w.proofs));
  assert.throws(() =>
    w.db.provision(hash(w.local), w.local, w.sealed, w.proofs.slice(1)),
  );
  assert.throws(() =>
    pin(p, { ...w.sealed, wraps: [...w.sealed.wraps, w.sealed.wraps[0]] }),
  );
  assert.throws(() =>
    w.devices[0].usb.open(
      w.local,
      f[0].id,
      { ...w.sealed, box: nonce() },
      (n) => w.db.freshness(n),
    ),
  );
});
for (const index of [0, 1, 2])
  test("independent execution with factor " + index, (t) => {
    const w = setup(t),
      d = w.devices[index],
      ticket = w.db.begin(w.intent);
    let a;
    if (index !== 2) {
      assert.deepEqual(d.usb.enroll(), d.f);
      const pair = d.usb.pair(w.local, d.f.id);
      possession(w.local, [d.f], [pair]);
      assert.equal(
        d.usb
          .open(w.local, d.f.id, w.sealed, (n) => w.db.freshness(n))
          .toString(),
        "fixture-only",
      );
      d.calls.length = 0;
      a = d.usb.approve(w.local, d.f.id, ticket);
      assert.deepEqual(d.calls, ["assert"]);
    } else a = d.approve(message("approve", ticket.request));
    assert.deepEqual(
      w.db.consume(ticket, a, w.pop(ticket), w.intent),
      ticket.request,
    );
    assert.throws(() => w.db.consume(ticket, a, w.pop(ticket), w.intent));
  });
test("reject altered signed scope, stale requests, server credentials and invalid authenticator assertions", (t) => {
  const w = setup(t),
    d = w.devices[0],
    ticket = w.db.begin(w.intent),
    r = ticket.request,
    challenge = enc(sha(message("approve", r)));
  const use = (proof, t = ticket, session = w.pop(ticket), intent = w.intent) =>
    w.db.consume(t, proof, session, intent);
  const a = d.assertion(challenge);
  for (const bad of [
    { flags: 1 },
    { flags: 4 },
    { flags: 13 },
    { origin: "https://server.invalid" },
    { domain: "bad.invalid" },
  ])
    assert.throws(() => use(d.assertion(challenge, bad)));
  for (const wrong of [
    d.assertion(nonce()),
    { ...a, id: w.devices[1].f.id },
    { ...a, kind: "phone" },
    w.proofs[0],
    { receipt: "ok" },
    device("server", "phone").approve(message("approve", r)),
  ])
    assert.throws(() => use(wrong));
  for (const part of [[], ["scope"], ["intent"]])
    for (const k in Object.keys(part.length ? r[part[0]] : r)) {
      const mod = structuredClone(ticket);
      (part.length ? mod.request[part[0]] : mod.request)[k] = "changed";
      assert.throws(() => use(a, mod));
    }
  assert.throws(() => review(w.local, ticket, undefined, r.expires));
  assert.throws(() => review(w.local, ticket, undefined, r.issued - 1));
  assert.throws(() => use(a, ticket, w.target.sign(message("session", r))));
  assert.throws(() =>
    use(a, ticket, w.pop(ticket), { ...w.intent, payloadHash: nonce() }),
  );
  assert.throws(() => w.db.begin({ ...w.intent, seconds: 31 }));
  assert.throws(() => w.db.begin({ ...w.intent, operation: "install" }));
  use(a);
});
test("two concurrent processes of verification and a reopened store permit one consumption", async (t) => {
  const w = setup(t),
    ticket = w.db.begin(w.intent),
    a = w.devices[1].approve(message("approve", ticket.request));
  const data = [w.file, w.target.secret, ticket, a, w.pop(ticket), w.intent];
  function race() {
    return new Promise((resolve, reject) => {
      const worker = new Worker(new URL("support/race.mjs", import.meta.url), {
        workerData: data,
      });
      worker.on("message", resolve);
      worker.on("error", reject);
    });
  }
  assert.deepEqual((await Promise.all([race(), race()])).sort(), [false, true]);
  assert.equal(await race(), false);
  assert.equal(w.db.audit().filter((x) => x[0] === "consume").length, 1);
});
test("survivor rekeys, revokes, cancels pending, replaces only with possession and blocks rollback", (t) => {
  const w = setup(t),
    d = w.devices[0],
    lost = w.devices[1],
    replacement = device("new");
  const old = w.db.begin(w.intent),
    a = lost.approve(message("approve", old.request));
  const rotate = (current, devices, newcomer) => {
    const p = {
      ...current.policy,
      revision: current.policy.revision + 1,
      previous: hash(current),
      credentialVersion: current.policy.credentialVersion + 1,
      factors: devices.map((d) => d.f),
    };
    const sealed = sealLocal(p, Buffer.from("changed")),
      next = pin(p, sealed);
    const ticket = w.db.begin(
      { ...w.intent, operation: "rotate", payloadHash: hash(next) },
      next,
    );
    const approval = d.usb.approve(current, d.f.id, ticket, next);
    const attempt = (proofs) =>
      w.db.rotate(ticket, approval, w.pop(ticket), { next, sealed, proofs });
    if (newcomer) assert.throws(() => attempt([]));
    const c = attempt(newcomer ? [newcomer.usb.pair(next, newcomer.f.id)] : []);
    assert.deepEqual(advance(current, c), next);
    assert.throws(() => advance(next, c));
    assert.throws(() => advance(current, { ...c, ack: nonce() }));
    assert.throws(() =>
      lost.usb.open(next, lost.f.id, sealed, (n) => w.db.freshness(n)),
    );
    assert.equal(
      d.usb.open(next, d.f.id, sealed, (n) => w.db.freshness(n)).toString(),
      "changed",
    );
    return next;
  };
  const reduced = rotate(w.local, [d]);
  assert.throws(() =>
    d.usb.open(w.local, d.f.id, w.sealed, (n) => w.db.freshness(n)),
  );
  assert.throws(() => w.db.consume(old, a, w.pop(old), w.intent));
  assert.throws(() => w.init());
  assert.throws(() => rotate(reduced, [d, lost], lost));
  const next = rotate(reduced, [d, replacement], replacement);
  const ticket = w.db.begin(w.intent);
  assert.throws(() =>
    w.db.consume(
      ticket,
      lost.approve(message("approve", ticket.request)),
      w.pop(ticket),
      w.intent,
    ),
  );
  w.db.consume(
    ticket,
    replacement.usb.approve(next, replacement.f.id, ticket),
    w.pop(ticket),
    w.intent,
  );
});
test("only the independent updater can authorize a newer exact artifact", () => {
  const { local, target, devices } = fixture(),
    bytes = Buffer.from("fixture"),
    artifactHash = enc(sha(bytes));
  const body = message("software", [
    local.policy.scope,
    "connector",
    2,
    artifactHash,
  ]);
  const check = (k, floor = 1, b = bytes) =>
    verifyUpdate(local, "connector", floor, b, {
      component: "connector",
      version: 2,
      artifactHash,
      signature: k.sign(body),
    });
  const updater = key("update");
  assert.equal(check(updater), 2);
  for (const k of [target, devices[2].signing, key("server")])
    assert.throws(() => check(k));
  assert.throws(() => check(updater, 2));
  assert.throws(() => check(updater, 1, Buffer.from("other")));
});
test("a counting security key must advance even for fresh nonces", (t) => {
  const w = setup(t),
    d = w.devices[0];
  function run(counter) {
    const ticket = w.db.begin(w.intent);
    const proof = d.assertion(enc(sha(message("approve", ticket.request))), {
      counter,
    });
    w.db.consume(ticket, proof, w.pop(ticket), w.intent);
  }
  run(2);
  for (const counter of [0, 1, 2]) assert.throws(() => run(counter));
  run(3);
});
