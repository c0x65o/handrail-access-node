import test from "node:test";
import assert from "node:assert/strict";
import { dual, approve, password } from "./support/dual.mjs";
import { device, key } from "./support/owner.mjs";
import { hash, policy, additions } from "@handrail/access/strict";
import {
  anchor,
  setupDual,
  edit,
  rekey,
  enrollRecovery,
  inspectOffline,
  readOffline,
  actionIntent,
  suspendIntent,
} from "@handrail/access/vault";

test("dual profile requires pinned FIDO enrollment, exact roster, no legacy transition", async (t) => {
  const { scope, phone, usb, spare, r, initial, vault, session } =
    await dual(t);
  assert.throws(() => enrollRecovery(scope, usb.f, usb.usb, "too-short"));
  assert.throws(() => enrollRecovery(scope, phone.f, phone.usb, password));
  for (const [s, f, x, digest] of [
    [scope, usb.f, r, hash(scope)],
    [scope, spare.f, r, hash(r)],
    [{ ...scope, tenant: "other" }, usb.f, r, hash(r)],
    [
      scope,
      usb.f,
      { ...r, key: spare.f.wrap },
      hash({ ...r, key: spare.f.wrap }),
    ],
  ])
    assert.throws(() => setupDual(s, phone.f, f, x, digest));
  const d = edit(initial, "create", "a", Buffer.from("private"));
  for (const factors of [
    [phone.f],
    [usb.f, phone.f],
    [phone.f, usb.f, spare.f],
  ])
    assert.throws(() => policy({ ...d.head.policy, factors }));
  delete d.blocks;
  await assert.rejects(vault.begin(d, "owner", session.point));
  delete d.head.policy.offline;
  assert.throws(() => additions(initial.head, d.head));
  await assert.rejects(
    rekey(initial, [phone.f, usb.f], async () => Buffer.alloc(1)),
  );
});
test("phone write, ciphertext-only backup, two factors required, rollback and corruption denied", async (t) => {
  const { initial, phone, usb, spare, vault, apply, objects } = await dual(t);
  const s = await apply(
    edit(initial, "create", "a", Buffer.from("private")),
    phone,
  );
  const checkpoint = anchor(s.head);
  usb.calls.length = 0;
  const file = await vault.backup(0);
  assert.equal(usb.calls.length, 0);
  assert.doesNotMatch(
    JSON.stringify(file),
    /wraps|private|fixture-only-password|master|grant/,
  );
  assert.equal(
    readOffline(file, checkpoint, "a", password, usb.usb).toString(),
    "private",
  );
  for (const [pass, key] of [
    ["", usb.usb],
    ["wrong-strong-password", usb.usb],
    [password, undefined],
    [password, spare.usb],
    [password, phone.usb],
  ])
    assert.throws(() => readOffline(file, checkpoint, "a", pass, key));
  const wrong = device("left"),
    call = wrong.usb.usb;
  wrong.usb.usb = (req) => ({ ...call(req), secret: key("other").d });
  assert.throws(() => readOffline(file, checkpoint, "a", password, wrong.usb));
  for (const corrupt of [
    (x) => x.blocks.pop(),
    (x) => x.blocks.push(x.blocks[0]),
    (x) => (x.blocks[0].jwe += "x"),
    (x) => (x.blocks[0].wraps = []),
    (x) => (x.manifest.scope.tenant = "other"),
    (x) => x.manifest.created--,
    (x) => (x.recipient.sign = phone.f.sign),
    (x) => (x.signature = phone.f.sign),
    (x) => (x.manifest.entries[0].id = "b"),
    (x) => (x.online = s.sealed),
  ]) {
    const x = structuredClone(file);
    corrupt(x);
    assert.throws(() => inspectOffline(x, checkpoint));
  }
  await assert.rejects(vault.backup(checkpoint.revision));
  const updated = await apply(edit(s, "update", "a", Buffer.from("new")), usb);
  const now = anchor(updated.head);
  assert.throws(() => inspectOffline(file, now));
  assert.equal(
    readOffline(file, now, "a", password, usb.usb, checkpoint).toString(),
    "private",
  );
  assert.ok(inspectOffline(file, checkpoint).ageSeconds >= 0);
  objects.delete(updated.sealed.catalog.entries[0].offlineHash);
  await assert.rejects(vault.backup(2));
});
test("either factor authorizes only the pinned item and AI session once; no read or grant substitution", async (t) => {
  const c = await dual(t),
    { initial, db, phone, usb, session, pop, vault } = c;
  await vault.apply(
    edit(initial, "create", "a", Buffer.from("x")),
    "owner",
    usb.usb,
    usb.f.id,
  );
  const s = await vault.current();
  assert.equal(
    (await vault.open("a", usb.usb, usb.f.id, "owner")).toString(),
    "x",
  );
  const i = actionIntent(
    s,
    "a",
    "vault.ai",
    hash(["exact", 1]),
    "owner",
    session.point,
    20,
  );
  for (const bad of [
    { operation: "grant" },
    { version: 1 },
    { item: "b" },
    { seconds: 61 },
  ])
    assert.throws(() => db.begin({ ...i, ...bad }));
  assert.throws(() => db.itemFreshness(s.sealed, "a", hash("nonce")));
  for (const d of [phone, usb]) {
    const ticket = db.begin(i),
      proof =
        d === usb
          ? usb.usb.approveAction(s, usb.f.id, ticket, i)
          : approve(d, ticket);
    for (const bad of [
      { requester: "other" },
      { sessionKey: key("other").point },
      { payloadHash: hash([]) },
      { operation: "vault.ssh" },
      { seconds: 21 },
    ])
      assert.throws(() =>
        db.consume(ticket, proof, pop(ticket), { ...i, ...bad }),
      );
    assert.throws(() => db.consume(ticket, proof, "invalid", i));
    db.consume(ticket, proof, pop(ticket), i);
    assert.throws(() => db.consume(ticket, proof, pop(ticket), i));
  }
  const gone = await c.apply(edit(s, "remove", "a"), phone);
  assert.throws(() =>
    actionIntent(gone, "a", "vault.ai", hash([]), "owner", session.point, 10),
  );
  assert.deepEqual((await vault.backup(0)).blocks, []);
});
test("suspension survives restart, cancels pending sessions and requires possession plus surviving hardware to rekey", async (t) => {
  const c = await dual(t),
    { initial, scope, phone, usb, spare, session, pop, apply } = c;
  const s = await apply(edit(initial, "create", "a", Buffer.from("x")), phone);
  const old = await c.vault.backup(0);
  const i = actionIntent(
    s,
    "a",
    "vault.session",
    hash("task"),
    "owner",
    session.point,
    10,
  );
  const stale = c.db.begin(i),
    stop = c.db.begin(suspendIntent(s, usb.f.id, "owner", session.point));
  assert.throws(() =>
    c.db.suspend(stop, approve(usb, stop), pop(stop), usb.f.id),
  );
  c.db.suspend(stop, approve(phone, stop), pop(stop), usb.f.id);
  c.restart();
  assert.equal(c.db.suspension(), usb.f.id);
  assert.throws(() =>
    c.db.consume(stale, approve(phone, stale), pop(stale), i),
  );
  assert.throws(() => c.db.begin(i));
  await assert.rejects(c.vault.backup(0));
  await assert.rejects(c.vault.open("a", usb.usb, usb.f.id, "owner"));
  const recipient = enrollRecovery(scope, spare.f, spare.usb, password, s.head);
  const d = await rekey(s, [phone.f, spare.f], async () => Buffer.from("x"), {
    recipient,
    trustedHash: hash(recipient),
  });
  await assert.rejects(apply(d, phone));
  await assert.rejects(apply(d, usb, [spare]));
  const next = await apply(d, phone, [spare]);
  assert.equal(c.db.suspension(), null);
  const a = anchor(next.head),
    file = await c.vault.backup(2);
  assert.throws(() => inspectOffline(old, a));
  assert.throws(() => readOffline(file, a, "a", password, usb.usb));
  assert.equal(readOffline(file, a, "a", password, spare.usb).toString(), "x");
  const other = device("newphone", "phone"),
    read = (id) => c.vault.open(id, spare.usb, spare.f.id, "owner");
  const lost = c.db.begin(
    suspendIntent(next, phone.f.id, "owner", session.point),
  );
  c.db.suspend(lost, approve(spare, lost), pop(lost), phone.f.id);
  const changed = await apply(
    await rekey(next, [other.f, spare.f], read, {
      recipient,
      trustedHash: hash(recipient),
    }),
    spare,
    [other],
  );
  const newPassword = password + "-next",
    fresh = enrollRecovery(
      scope,
      spare.f,
      spare.usb,
      newPassword,
      changed.head,
    );
  const final = await apply(
    await rekey(changed, [other.f, spare.f], read, {
      recipient: fresh,
      trustedHash: hash(fresh),
    }),
    other,
  );
  const last = await c.vault.backup(3);
  assert.throws(() =>
    readOffline(last, anchor(final.head), "a", password, spare.usb),
  );
  assert.equal(
    readOffline(
      last,
      anchor(final.head),
      "a",
      newPassword,
      spare.usb,
    ).toString(),
    "x",
  );
  assert.equal(
    readOffline(
      file,
      anchor(final.head),
      "a",
      password,
      spare.usb,
      a,
    ).toString(),
    "x",
  );
});

test("published portable offline file opens with no network service or online vault", async () => {
  const { readFileSync } = await import("node:fs");
  const load = (name) =>
    JSON.parse(
      readFileSync(new URL("./support/" + name + ".json", import.meta.url)),
    );
  const file = load("offline"),
    expected = load("checkpoint");
  assert.equal(
    readOffline(
      file,
      expected,
      "example",
      password,
      device("left").usb,
    ).toString(),
    "synthetic example",
  );
  assert.throws(() =>
    inspectOffline(file, {
      ...expected,
      scope: { ...expected.scope, tenant: "other" },
    }),
  );
});

test("target records a staged backup once across restart and rejects a reset head or stale worker", async (t) => {
  const c = await dual(t);
  const s = await c.apply(
    edit(c.initial, "create", "a", Buffer.from("entry")),
    c.usb,
  );
  const checkpoint = anchor(s.head);
  await assert.rejects(c.vault.currentDual(anchor(c.initial.head)));
  assert.deepEqual(await c.vault.currentDual(checkpoint), s);
  const file = await c.vault.backup(c.db.backupFloor());
  assert.throws(() => c.db.acceptBackup({ ...file, blocks: [] }, 0));
  assert.deepEqual(c.db.acceptBackup(file, 0), checkpoint);
  c.restart();
  assert.equal(c.db.backupFloor(), 2);
  await assert.rejects(c.vault.backup(0));
  assert.throws(() => c.db.acceptBackup(file, 0));
  const next = await c.apply(
    edit(s, "update", "a", Buffer.from("changed")),
    c.phone,
  );
  await assert.rejects(c.vault.currentDual(checkpoint));
  const pending = await c.vault.backup(2);
  await c.apply(edit(next, "remove", "a"), c.usb);
  assert.throws(() => c.db.acceptBackup(pending, 2));
  assert.deepEqual(c.db.audit().filter((e) => e[0] === "backup").length, 1);
});
