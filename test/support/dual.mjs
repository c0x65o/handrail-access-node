import { fixture } from "./owner.mjs";
import { StrictTarget } from "@handrail/access/target";
import { hash, message } from "@handrail/access/strict";
import { OwnerVault, setupDual, enrollRecovery } from "@handrail/access/vault";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
export const password = "fixture-only-password";
export const pair = (d, head) => d.approve(message("pair", head));
export const approve = (d, t) => d.approve(message("approve", t.request));
export async function dual(t, store) {
  const {
    devices: [usb, spare, phone],
    target,
    policy: { scope },
    session,
    pop,
  } = fixture();
  const dir = mkdtempSync(tmpdir() + "/dual-");
  const objects = new Map();
  store ??= {
    put: async (v) => {
      objects.set(hash(v), structuredClone(v));
      return hash(v);
    },
    read: async (id) => structuredClone(objects.get(id)),
  };
  const r = enrollRecovery(scope, usb.f, usb.usb, password);
  const initial = setupDual(scope, phone.f, usb.f, r, hash(r));
  const start = () => {
    const db = new StrictTarget(dir + "/db", target.secret);
    return { db, vault: new OwnerVault(db, store) };
  };
  const ctx = start();
  t.after(() => {
    ctx.db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  await ctx.vault.provision(
    hash(initial.head),
    initial,
    [phone, usb].map((d) => pair(d, initial.head)),
  );
  const apply = async (draft, d, added = []) => {
    const ticket = await ctx.vault.begin(draft, "owner", session.point);
    await ctx.vault.commit(
      ticket,
      approve(d, ticket),
      pop(ticket),
      draft.head,
      added.map((x) => pair(x, draft.head)),
    );
    return ctx.vault.current();
  };
  return Object.assign(ctx, {
    initial,
    usb,
    spare,
    phone,
    session,
    pop,
    scope,
    r,
    objects,
    apply,
    restart() {
      ctx.db.close();
      Object.assign(ctx, start());
    },
  });
}
