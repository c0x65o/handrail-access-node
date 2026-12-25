import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fixture, device } from "./support/owner.mjs";
import { StrictTarget } from "@handrail/access/target";
import { hash, message, policy } from "@handrail/access/strict";
import {
  OwnerVault,
  setup,
  edit,
  rekey,
  catalog,
} from "@handrail/access/vault";

test("strict vault one phone + one USB, authenticated mutations, recovery and revival denial", async (t) => {
  const { devices, policy: p, target, session, pop } = fixture();
  const [usb, spare, phone] = devices;
  const dir = mkdtempSync(tmpdir() + "/owner-vault-");
  const db = new StrictTarget(dir + "/target", target.secret);
  t.after(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const objects = new Map();
  const store = {
    put: async (v) => {
      objects.set(hash(v), structuredClone(v));
      return hash(v);
    },
    read: async (id) => structuredClone(objects.get(id)),
  };
  const vault = new OwnerVault(db, store);
  const initial = setup(p.scope, [usb.f, phone.f]);
  const pair = (d, head) => d.approve(message("pair", head));
  const proofs = [pair(usb, initial.head), pair(phone, initial.head)];
  for (const factors of [[usb.f], [phone.f], [usb.f, spare.f]])
    assert.throws(() => policy({ ...p, factors }));
  await assert.rejects(
    vault.provision(hash(initial.head), initial, proofs.slice(1)),
  );
  assert.equal(objects.size, 0);
  await vault.provision(hash(initial.head), initial, proofs);
  const proceed = async (d, auth, added = []) => {
    const ticket = await vault.begin(d, "owner", session.point);
    const approval = auth.approve(message("approve", ticket.request));
    const commit = () =>
      vault.commit(
        ticket,
        approval,
        pop(ticket),
        d.head,
        added.map((x) => pair(x, d.head)),
      );
    await assert.rejects(vault.commit(ticket, approval, "invalid", d.head));
    await commit();
    await assert.rejects(commit());
    return vault.current();
  };
  const read = (id) => vault.open(id, usb.usb, usb.f.id);
  const probe = edit(initial, "create", "probe", Buffer.from("local-only"));
  await vault.apply(probe, "operator", usb.usb, usb.f.id);
  assert.equal((await read("probe")).toString(), "local-only");
  await vault.apply(
    edit(await vault.current(), "remove", "probe"),
    "operator",
    usb.usb,
    usb.f.id,
  );
  await assert.rejects(read("probe"));
  const create = edit(
    await vault.current(),
    "create",
    "asset1",
    Buffer.from("fixture private one"),
  );
  await assert.rejects(read("asset1"));
  let s = await proceed(create, phone);
  const stale = s;
  assert.equal((await read("asset1")).toString(), "fixture private one");
  assert.throws(() => edit(s, "create", "asset1", Buffer.from("x")));
  const tampered = edit(s, "remove", "asset1");
  tampered.sealed.catalog.item = "asset2";
  await assert.rejects(vault.begin(tampered, "owner", session.point));
  s = await proceed(edit(s, "create", "asset2", Buffer.from("two")), usb);
  const bad = edit(s, "remove", "asset2");
  bad.sealed.catalog.entries = [];
  bad.head.sealHash = hash(bad.sealed);
  await assert.rejects(vault.begin(bad, "owner", session.point));
  s = await proceed(edit(s, "update", "asset1", Buffer.from("changed")), phone);
  assert.equal((await read("asset1")).toString(), "changed");
  assert.throws(() =>
    db.itemFreshness(stale.sealed, "asset1", hash("challenge")),
  );
  const replacement = device("replacement");
  const old = catalog(s).entries;
  const interrupted = async (id) => {
    if (id === "asset2") throw Error("cancel");
    return read(id);
  };
  await assert.rejects(rekey(s, [replacement.f, phone.f], interrupted));
  assert.deepEqual(await vault.current(), s);
  const next = await rekey(s, [replacement.f, phone.f], read);
  await assert.rejects(proceed(next, phone));
  s = await proceed(next, phone, [replacement]);
  assert.ok(catalog(s).entries.every((r, i) => r.sealHash !== old[i].sealHash));
  await assert.rejects(read("asset1"));
  const recover = (id) => vault.open(id, replacement.usb, replacement.f.id);
  assert.equal((await recover("asset2")).toString(), "two");
  assert.equal((await recover("asset1")).toString(), "changed");
  const revive = await rekey(s, [usb.f, phone.f], recover);
  await assert.rejects(proceed(revive, phone, [usb]));
  s = await proceed(edit(s, "remove", "asset2"), replacement);
  await assert.rejects(recover("asset2"));
  assert.deepEqual(
    catalog(s).entries.map((x) => x.id),
    ["asset1"],
  );
  assert.ok(
    !JSON.stringify([...objects.values()]).includes("fixture private one"),
  );
  objects.set(s.head.sealHash, initial.sealed);
  await assert.rejects(vault.current());
});
