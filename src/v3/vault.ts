// Trusted installation only. The relay receives immutable ciphertext and
// opaque item identifiers. Local target state selects the current revision.
import { randomBytes, generateKeyPairSync, sign } from "node:crypto";
import {
  additions,
  enc,
  dec,
  message,
  hash,
  pin,
  policy,
  possession,
  requireStrict,
  type Factor,
  type Pin,
  type Proof,
  type Sealed,
  type Ticket,
  type StrictRelay,
} from "./strict.js";
import { sealLocal, type InstalledFido } from "./workstation.js";
import { type StrictTarget } from "./target.js";
import {
  catalog,
  checkEdit,
  itemPin,
  itemPolicy,
  type Snapshot,
  type Catalog,
} from "./catalog.js";
export { catalog, checkEdit, itemPin, type Snapshot };

export type Draft = Snapshot & { items: Sealed[] };
type Store = Pick<StrictRelay, "put" | "read">;
function snapshot(p: Pin["policy"], c: Catalog, items: Sealed[]): Draft {
  const sealed = { ...sealLocal(p, randomBytes(32)), catalog: c };
  const d = { head: pin(p, sealed), sealed, items };
  catalog(d);
  return d;
}
function successor(head: Pin, factors: Factor[]) {
  const p = head.policy;
  return policy({
    ...p,
    factors,
    revision: p.revision + 1,
    credentialVersion: p.credentialVersion + 1,
    previous: hash(head),
  });
}
export function setup(scope: Pin["policy"]["scope"], factors: Factor[]) {
  const p = policy({
    v: 3,
    scope,
    revision: 1,
    previous: "genesis",
    credentialVersion: 1,
    operations: ["vault.manage"],
    maxSeconds: 60,
    factors,
  });
  return snapshot(p, { action: "setup", item: "all", entries: [] }, []);
}
function entry(p: Pin["policy"], id: string, value: Buffer) {
  const row = { id, revision: p.revision, previous: p.previous };
  const sealed = sealLocal(itemPolicy(p, row), value);
  return { row: { ...row, sealHash: hash(sealed) }, sealed };
}
export function edit(
  current: Snapshot,
  action: "create" | "update" | "remove",
  id: string,
  value?: Buffer,
) {
  const p = successor(current.head, current.head.policy.factors);
  const entries = catalog(current).entries.filter((x) => x.id !== id);
  const items: Sealed[] = [];
  if (action !== "remove") {
    requireStrict(value);
    const x = entry(p, id, value);
    items.push(x.sealed);
    entries.push(x.row);
    entries.sort((a, b) => (a.id < b.id ? -1 : 1));
  } else requireStrict(value === undefined);
  const draft = snapshot(p, { action, item: id, entries }, items);
  checkEdit(current, draft);
  return draft;
}
// open returns an owned temporary buffer. No partial roster is committed.
export async function rekey(
  current: Snapshot,
  factors: Factor[],
  open: (id: string) => Promise<Buffer>,
) {
  const before = structuredClone(current);
  const p = successor(before.head, factors),
    entries: Catalog["entries"] = [],
    items: Sealed[] = [];
  for (const { id } of catalog(before).entries) {
    const value = await open(id);
    try {
      const x = entry(p, id, value);
      entries.push(x.row);
      items.push(x.sealed);
    } finally {
      value.fill(0);
    }
  }
  const draft = snapshot(p, { action: "rekey", item: "all", entries }, items);
  additions(before.head, draft.head);
  checkEdit(before, draft);
  return draft;
}

export class OwnerVault {
  constructor(
    private target: StrictTarget,
    private store: Store,
  ) {}
  async current(): Promise<Snapshot> {
    const head = this.target.current();
    const s = {
      head,
      sealed: (await this.store.read(head.sealHash)) as Sealed,
    };
    catalog(s);
    return s;
  }
  async open(id: string, usb: InstalledFido, factorId: string) {
    const s = await this.current(),
      local = itemPin(s, id);
    const box = (await this.store.read(local.sealHash)) as Sealed;
    return usb.open(local, factorId, box, (n) =>
      this.target.itemFreshness(s.sealed, id, n),
    );
  }
  private async stage(d: Draft) {
    const rows = catalog(d).entries.filter(
      (x) => x.revision === d.head.policy.revision,
    );
    requireStrict(rows.length === d.items.length);
    for (const [i, row] of rows.entries()) {
      const value = d.items[i];
      requireStrict(
        pin(itemPolicy(d.head.policy, row), value).sealHash === row.sealHash,
      );
      await this.persist(row.sealHash, value);
    }
    await this.persist(d.head.sealHash, d.sealed);
  }
  private async persist(id: string, value: Sealed) {
    requireStrict(
      (await this.store.put(value)) === id &&
        hash(await this.store.read(id)) === id,
    );
  }
  async provision(confirmedHash: string, draft: Draft, proofs: Proof[]) {
    const d = structuredClone(draft),
      a = structuredClone(proofs);
    requireStrict(
      d.head.policy.revision === 1 && hash(d.head) === confirmedHash,
    );
    possession(d.head, d.head.policy.factors, a);
    await this.stage(d);
    return this.target.provision(confirmedHash, d.head, d.sealed, a);
  }
  // The requester key is ephemeral and never leaves this installed client.
  async apply(
    draft: Draft,
    requester: string,
    device: InstalledFido,
    id: string,
    proofs: Proof[] = [],
  ) {
    const next = structuredClone(draft),
      before = await this.current();
    checkEdit(before, next);
    const session = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const pub = session.publicKey.export({ format: "jwk" });
    const point = enc(
      Buffer.concat([Buffer.from([4]), dec(pub.x!, 32), dec(pub.y!, 32)]),
    );
    const ticket = await this.begin(next, requester, point);
    const approval = device.approveVault(before, id, ticket, next);
    const sessionProof = enc(
      sign("sha256", message("session", ticket.request), session.privateKey),
    );
    return this.commit(ticket, approval, sessionProof, next.head, proofs);
  }
  async begin(draft: Draft, requester: string, sessionKey: string) {
    const d = structuredClone(draft);
    checkEdit(await this.current(), d);
    additions(this.target.current(), d.head);
    await this.stage(d);
    return this.target.begin(
      {
        operation: "rotate",
        payloadHash: hash(d.head),
        seconds: 60,
        requester,
        sessionKey,
      },
      d.head,
    );
  }
  async commit(
    ticket: Ticket,
    approval: Proof,
    sessionProof: string,
    next: Pin,
    proofs: Proof[] = [],
  ) {
    const args = structuredClone({ ticket, approval, next, proofs });
    const sealed = (await this.store.read(args.next.sealHash)) as Sealed;
    checkEdit(await this.current(), { head: args.next, sealed });
    return this.target.rotate(args.ticket, args.approval, sessionProof, {
      next: args.next,
      sealed,
      proofs: args.proofs,
    });
  }
}
