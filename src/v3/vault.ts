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
  review,
  type Factor,
  type Recipient,
  type Intent,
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
import {
  anchor,
  checkBlock,
  sealBlock,
  exportOffline,
  type Block,
} from "./offline.js";
export {
  anchor,
  enrollRecovery,
  generateRecoveryPassword,
  exportOffline,
  inspectOffline,
  readOffline,
  type Block,
  type Certificate,
  type Checkpoint,
  type OfflineFile,
} from "./offline.js";
export { catalog, checkEdit, itemPin, type Snapshot };

export type Draft = Snapshot & { items: Sealed[]; blocks?: Block[] };
type Store = Pick<StrictRelay, "put" | "read"> &
  Partial<Pick<StrictRelay, "readOffline">>;
function snapshot(
  p: Pin["policy"],
  c: Catalog,
  items: Sealed[],
  blocks: Block[] = [],
): Draft {
  const sealed = { ...sealLocal(p, randomBytes(32)), catalog: c };
  const d = {
    head: pin(p, sealed),
    sealed,
    items,
    ...(p.offline ? { blocks } : {}),
  };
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
export function setupDual(
  scope: Pin["policy"]["scope"],
  phone: Factor,
  fido: Factor,
  offline: Recipient,
  trustedRecipientHash: string,
) {
  requireStrict(hash(offline) === trustedRecipientHash);
  const p = policy({
    v: 3,
    scope,
    offline,
    revision: 1,
    credentialVersion: 1,
    previous: "genesis",
    operations: ["vault.manage"],
    maxSeconds: 60,
    factors: [phone, fido],
  });
  return snapshot(p, { action: "setup", item: "all", entries: [] }, []);
}
function entry(p: Pin["policy"], id: string, value: Buffer, blocks: Block[]) {
  const row = { id, revision: p.revision, previous: p.previous };
  const sealed = sealLocal(itemPolicy(p, row), value);
  const offline = p.offline ? sealBlock(p, id, value) : undefined;
  if (offline) blocks.push(offline);
  return {
    row: {
      ...row,
      sealHash: hash(sealed),
      ...(offline ? { offlineHash: hash(offline) } : {}),
    },
    sealed,
  };
}
export function edit(
  current: Snapshot,
  action: "create" | "update" | "remove",
  id: string,
  value?: Buffer,
) {
  const p = successor(current.head, current.head.policy.factors);
  const entries = catalog(current).entries.filter((x) => x.id !== id);
  const items: Sealed[] = [],
    blocks: Block[] = [];
  if (action !== "remove") {
    requireStrict(value);
    const x = entry(p, id, value, blocks);
    items.push(x.sealed);
    entries.push(x.row);
    entries.sort((a, b) => (a.id < b.id ? -1 : 1));
  } else requireStrict(value === undefined);
  const draft = snapshot(p, { action, item: id, entries }, items, blocks);
  checkEdit(current, draft);
  return draft;
}
// open returns an owned temporary buffer. No partial roster is committed.
export async function rekey(
  current: Snapshot,
  factors: Factor[],
  open: (id: string) => Promise<Buffer>,
  recovery?: { recipient: Recipient; trustedHash: string },
) {
  const before = structuredClone(current);
  requireStrict(!!before.head.policy.offline === !!recovery);
  if (recovery)
    requireStrict(hash(recovery.recipient) === recovery.trustedHash);
  const next = {
    ...before.head.policy,
    factors,
    revision: before.head.policy.revision + 1,
    credentialVersion: before.head.policy.revision + 1,
    previous: hash(before.head),
    ...(recovery ? { offline: recovery.recipient } : {}),
  };
  const p = policy(next),
    blocks: Block[] = [],
    entries: Catalog["entries"] = [],
    items: Sealed[] = [];
  for (const { id } of catalog(before).entries) {
    const value = await open(id);
    try {
      const x = entry(p, id, value, blocks);
      entries.push(x.row);
      items.push(x.sealed);
    } finally {
      value.fill(0);
    }
  }
  const draft = snapshot(
    p,
    { action: "rekey", item: "all", entries },
    items,
    blocks,
  );
  additions(before.head, draft.head);
  checkEdit(before, draft);
  return draft;
}

/** One ephemeral requester. Proof of possession never replaces approval. */
export class OwnerSession {
  #key: import("node:crypto").KeyObject | undefined;
  readonly publicKey: string;
  constructor() {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    this.#key = pair.privateKey;
    const { x, y } = pair.publicKey.export({ format: "jwk" });
    this.publicKey = enc(
      Buffer.concat([Buffer.from([4]), dec(x!, 32), dec(y!, 32)]),
    );
  }
  proof(local: Pin, ticket: Ticket, expected: Intent, preparedNext?: Pin) {
    requireStrict(
      this.#key &&
        expected.sessionKey === this.publicKey &&
        hash(expected) === hash(ticket.request.intent),
    );
    review(local, ticket, preparedNext);
    const key = this.#key;
    this.#key = undefined;
    return enc(sign("sha256", message("session", ticket.request), key));
  }
}

export function actionIntent(
  current: Snapshot,
  id: string,
  operation: "vault.ai" | "vault.session" | "vault.ssh" | "vault.read",
  payloadHash: string,
  requester: string,
  sessionKey: string,
  seconds: number,
): Intent {
  const row = catalog(current).entries.find((r) => r.id === id);
  requireStrict(current.head.policy.offline && row);
  return {
    operation,
    item: id,
    version: row.revision,
    payloadHash,
    requester,
    sessionKey,
    seconds,
  };
}
export function suspendIntent(
  current: Snapshot,
  lost: string,
  requester: string,
  sessionKey: string,
): Intent {
  requireStrict(
    current.head.policy.offline &&
      current.head.policy.factors.some((f) => f.id === lost),
  );
  return {
    operation: "vault.suspend",
    item: "all",
    version: current.head.policy.revision,
    payloadHash: hash(["suspend", lost]),
    requester,
    sessionKey,
    seconds: 60,
  };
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
  async currentDual(expected: import("./offline.js").Checkpoint) {
    const digest = hash(expected);
    const s = await this.current();
    requireStrict(hash(anchor(s.head)) === digest);
    return s;
  }
  async open(
    id: string,
    usb: InstalledFido,
    factorId: string,
    requester?: string,
  ) {
    const s = await this.current(),
      local = itemPin(s, id);
    const box = (await this.store.read(local.sealHash)) as Sealed;
    if (s.head.policy.offline) {
      requireStrict(requester);
      return usb.open(local, factorId, box, (n) => {
        const session = new OwnerSession();
        const i = actionIntent(
          s,
          id,
          "vault.read",
          hash(["read", n]),
          requester,
          session.publicKey,
          60,
        );
        const ticket = this.target.begin(i);
        const proof = usb.approveAction(s, factorId, ticket, i);
        return this.target.consumeRead(
          ticket,
          proof,
          session.proof(s.head, ticket, i),
          i,
          n,
        );
      });
    }
    requireStrict(requester === undefined);
    return usb.open(local, factorId, box, (n) =>
      this.target.itemFreshness(s.sealed, id, n),
    );
  }
  async backup(previousRevision: number) {
    const current = this.target.current();
    const result = await exportOffline(
      this.target.certificate(),
      anchor(current),
      (id) =>
        this.store.readOffline
          ? this.store.readOffline(id)
          : this.store.read(id),
      previousRevision,
    );
    requireStrict(
      hash(this.target.current()) === hash(current) &&
        this.target.backupFloor() <= previousRevision &&
        !this.target.suspension(),
    );
    return result;
  }
  private async stage(d: Draft) {
    const rows = catalog(d).entries.filter(
      (x) => x.revision === d.head.policy.revision,
    );
    requireStrict(rows.length === d.items.length);
    const p = d.head.policy;
    requireStrict(
      p.offline ? d.blocks?.length === rows.length : d.blocks === undefined,
    );
    if (p.offline)
      for (const [i, row] of rows.entries()) {
        const { b } = checkBlock(d.blocks![i], p.scope, p.offline, {
          ...row,
          offlineHash: row.offlineHash!,
        });
        await this.persist(row.offlineHash!, b);
      }
    for (const [i, row] of rows.entries()) {
      const value = d.items[i];
      requireStrict(
        pin(itemPolicy(d.head.policy, row), value).sealHash === row.sealHash,
      );
      await this.persist(row.sealHash, value);
    }
    await this.persist(d.head.sealHash, d.sealed);
  }
  private async persist(id: string, value: Sealed | Block) {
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
    const session = new OwnerSession();
    const ticket = await this.begin(next, requester, session.publicKey);
    const approval = device.approveVault(before, id, ticket, next);
    const sessionProof = session.proof(
      before.head,
      ticket,
      {
        requester,
        operation: "rotate",
        seconds: 60,
        payloadHash: hash(next.head),
        sessionKey: session.publicKey,
      },
      next.head,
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
    const p = args.next.policy;
    if (p.offline) {
      for (const row of catalog({ head: args.next, sealed }).entries) {
        checkBlock(
          await this.store.read(row.offlineHash!),
          p.scope,
          p.offline,
          { ...row, offlineHash: row.offlineHash! },
        );
        const data = (await this.store.read(row.sealHash)) as Sealed;
        requireStrict(pin(itemPolicy(p, row), data).sealHash === row.sealHash);
      }
    }
    return this.target.rotate(args.ticket, args.approval, sessionProof, {
      next: args.next,
      sealed,
      proofs: args.proofs,
    });
  }
}
