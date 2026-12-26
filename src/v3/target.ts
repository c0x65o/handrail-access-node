import {
  anchor,
  inspectOffline,
  describe,
  type Certificate,
} from "./offline.js";
import { itemPin, catalog, checkEdit } from "./catalog.js";
// Install on the independent target ONLY. One trusted SQLite file per resource.
import { DatabaseSync } from "node:sqlite";
import { sign, type KeyObject } from "node:crypto";
import {
  dec,
  additions,
  canonical,
  checkedPin,
  enc,
  hash,
  message,
  nonce,
  now,
  owner,
  pin,
  policy,
  possession,
  requireStrict,
  review,
  signature,
  type Intent,
  type Pin,
  type Proof,
  type Sealed,
  type Ticket,
} from "./strict.js";

export type Rotation = { next: Pin; sealed: Sealed; proofs: Proof[] };
export type Change = {
  ticket: Ticket;
  approval: Proof;
  rotation: Rotation;
  committed: number;
  ack: string;
};

function validateRotation(current: Pin, r: Rotation) {
  const added = additions(current, r.next);
  requireStrict(hash(pin(r.next.policy, r.sealed)) === hash(r.next));
  possession(r.next, added, r.proofs);
}
// Advance a trusted local pin by one committed link. Persist via local compare-and-swap.
export function advance(current: Pin, c: Change) {
  const { ticket, approval, rotation, committed, ack } = c;
  validateRotation(current, rotation);
  review(current, ticket, rotation.next, committed);
  owner(current, ticket, approval);
  if (current.policy.offline)
    requireStrict(
      rotation.next.policy.factors.some((f) => f.id === approval.id),
    );
  signature(
    current.policy.scope.targetKey,
    message("commit", [ticket.request, committed]),
    ack,
  );
  return checkedPin(rotation.next);
}

export class StrictTarget {
  private db: DatabaseSync;
  constructor(
    file: string,
    private key: KeyObject,
  ) {
    requireStrict(file !== ":memory:" && file.length > 0);
    this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY CHECK(id=1),head TEXT,clock INTEGER);
 CREATE TABLE IF NOT EXISTS vault(id INTEGER PRIMARY KEY CHECK(id=1),sealed TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS recovery(id INTEGER PRIMARY KEY CHECK(id=1),created INTEGER NOT NULL,suspended TEXT,exported INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY,expires INTEGER);
 CREATE TABLE IF NOT EXISTS counters(id TEXT PRIMARY KEY,value INTEGER);
 CREATE TABLE IF NOT EXISTS retired(key TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,event TEXT);`);
  }
  close() {
    this.db.close();
  }
  private transaction<T>(fn: () => T) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const v = fn();
      this.db.exec("COMMIT");
      return v;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  private counter(proof: Proof) {
    if (proof.kind !== "fido") return;
    const value = dec(proof.auth, 37).readUInt32BE(33);
    const previous = Number(
      this.db.prepare("SELECT value FROM counters WHERE id=?").get(proof.id)
        ?.value ?? 0,
    );
    requireStrict(value > previous || (value === 0 && previous === 0));
    this.db
      .prepare("INSERT OR REPLACE INTO counters VALUES(?,?)")
      .run(proof.id, value);
  }
  private log(event: unknown) {
    this.db.prepare("INSERT INTO audit(event) VALUES(?)").run(canonical(event));
  }
  audit() {
    return this.db
      .prepare("SELECT event FROM audit ORDER BY seq")
      .all()
      .map((x) => JSON.parse(String(x.event)));
  }
  private sign(body: Buffer) {
    return enc(sign("sha256", body, this.key));
  }
  private state() {
    const row = this.db.prepare("SELECT * FROM state").get();
    requireStrict(row && Number(row.clock) <= now());
    const current = checkedPin(JSON.parse(String(row.head)));
    return current;
  }
  current() {
    return this.state();
  }
  // Local ceremony only. trustedHash is physically confirmed, never learned from the relay.
  provision(trustedHash: string, local: Pin, sealed: Sealed, proofs: Proof[]) {
    return this.transaction(() => {
      const initial = pin(policy(local.policy), sealed);
      requireStrict(
        initial.policy.revision === 1 &&
          hash(initial) === trustedHash &&
          hash(local) === trustedHash,
      );
      signature(
        initial.policy.scope.targetKey,
        message("setup", initial),
        this.sign(message("setup", initial)),
      );
      possession(initial, initial.policy.factors, proofs);
      if (this.db.prepare("SELECT id FROM state").get()) {
        requireStrict(hash(this.state()) === trustedHash);
        return initial;
      }
      if (initial.policy.operations.includes("vault.manage")) {
        catalog({ head: initial, sealed });
        this.db.prepare("INSERT INTO vault VALUES(1,?)").run(canonical(sealed));
      }
      if (initial.policy.offline) {
        requireStrict(initial.policy.operations[0] === "vault.manage");
        this.db.prepare("INSERT INTO recovery VALUES(1,?,NULL,0)").run(now());
      }
      for (const proof of proofs) this.counter(proof);
      this.db
        .prepare("INSERT INTO state VALUES(1,?,?)")
        .run(canonical(initial), now());
      this.log(["provision", initial]);
      return initial;
    });
  }
  // Fresh pin confirmation for an installed client. No key or data is released.
  freshness(challenge: string) {
    dec(challenge, 32);
    return this.sign(message("current", [hash(this.state()), challenge]));
  }
  itemFreshness(sealed: Sealed, id: string, challenge: string) {
    dec(challenge, 32);
    const head = this.state();
    requireStrict(!head.policy.offline);
    const entry = itemPin({ head, sealed }, id);
    return this.sign(message("current", [hash(entry), challenge]));
  }
  private snapshot(head: Pin) {
    const row = this.db.prepare("SELECT sealed FROM vault WHERE id=1").get();
    requireStrict(row);
    return { head, sealed: JSON.parse(String(row.sealed)) as Sealed };
  }
  private recovery() {
    const row = this.db.prepare("SELECT * FROM recovery WHERE id=1").get();
    requireStrict(row);
    return {
      created: Number(row.created),
      exported: Number(row.exported),
      suspended: row.suspended === null ? null : String(row.suspended),
    };
  }
  suspension() {
    return this.recovery().suspended;
  }
  backupFloor() {
    return this.recovery().exported;
  }
  // Record only after durable staging. No secret or user prompt is needed.
  acceptBackup(file: unknown, previousRevision: number) {
    return this.transaction(() => {
      const head = this.state(),
        r = this.recovery();
      requireStrict(
        !r.suspended &&
          previousRevision === r.exported &&
          head.policy.revision > r.exported,
      );
      const { snapshot } = inspectOffline(file, anchor(head));
      requireStrict(
        hash(snapshot.manifest) ===
          hash(describe(this.snapshot(head), r.created)),
      );
      this.db
        .prepare("UPDATE recovery SET exported=? WHERE id=1")
        .run(head.policy.revision);
      this.log(["backup", head.policy.revision, hash(snapshot.manifest)]);
      return anchor(head);
    });
  }
  certificate(): Certificate {
    return this.transaction(() => {
      const head = this.state(),
        r = this.recovery();
      requireStrict(head.policy.offline && !r.suspended);
      const manifest = describe(this.snapshot(head), r.created);
      return {
        manifest,
        recipient: head.policy.offline,
        signature: this.sign(message("offline.snapshot", manifest)),
      };
    });
  }
  begin(intent: Intent, next?: Pin): Ticket {
    return this.transaction(() => {
      const current = this.state(),
        p = current.policy,
        issued = now();
      const request: Ticket["request"] = {
        v: 3,
        scope: p.scope,
        revision: p.revision,
        policyHash: hash(p),
        sealHash: current.sealHash,
        credentialVersion: p.credentialVersion,
        nonce: nonce(),
        issued,
        expires: issued + 60,
        mode: next ? "rotate" : "execute",
        intent: structuredClone(intent),
      };
      const t = {
        request,
        signature: this.sign(message("challenge", request)),
      };
      requireStrict(
        next || !p.operations.includes("vault.manage") || p.offline,
      );
      if (p.offline) {
        const lost = this.suspension();
        if (next) {
          additions(current, next);
          if (lost)
            requireStrict(!next.policy.factors.some((f) => f.id === lost));
        } else {
          requireStrict(!lost || intent.operation === "vault.read");
          if (intent.operation !== "vault.suspend") {
            const row = catalog(this.snapshot(current)).entries.find(
              (x) => x.id === intent.item,
            );
            requireStrict(row && row.revision === intent.version);
          }
        }
      }
      review(current, t, next);
      this.db.prepare("DELETE FROM pending WHERE expires<=?").run(issued);
      this.db
        .prepare("INSERT INTO pending VALUES(?,?)")
        .run(hash(request), request.expires);
      this.db.prepare("UPDATE state SET clock=?").run(issued);
      this.log(["begin", request]);
      return t;
    });
  }
  private take(t: Ticket, a: Proof, sessionProof: string, next?: Pin) {
    const current = this.state();
    review(current, t, next);
    owner(current, t, a);
    if (current.policy.offline) requireStrict(a.id !== this.suspension());
    this.counter(a);
    signature(
      t.request.intent.sessionKey,
      message("session", t.request),
      sessionProof,
    );
    requireStrict(
      this.db
        .prepare("DELETE FROM pending WHERE id=? AND expires>?")
        .run(hash(t.request), now()).changes === 1,
    );
    this.db.prepare("UPDATE state SET clock=?").run(now());
    return current;
  }
  suspend(t: Ticket, a: Proof, sessionProof: string, lost: string) {
    return this.transaction(() => {
      const i = t.request.intent;
      requireStrict(
        t.request.mode === "execute" &&
          i.operation === "vault.suspend" &&
          i.payloadHash === hash(["suspend", lost]) &&
          lost !== a.id,
      );
      const head = this.take(t, a, sessionProof);
      requireStrict(
        head.policy.offline &&
          !this.suspension() &&
          head.policy.factors.some((f) => f.id === lost),
      );
      this.db.prepare("UPDATE recovery SET suspended=? WHERE id=1").run(lost);
      this.db.exec("DELETE FROM pending");
      this.log(["suspend", t.request, a.id, lost]);
    });
  }
  consumeRead(
    t: Ticket,
    a: Proof,
    sessionProof: string,
    expected: Intent,
    challenge: string,
  ) {
    return this.transaction(() => {
      dec(challenge, 32);
      requireStrict(
        expected.operation === "vault.read" &&
          expected.item &&
          expected.payloadHash === hash(["read", challenge]) &&
          hash(expected) === hash(t.request.intent),
      );
      const head = this.take(t, a, sessionProof);
      requireStrict(head.policy.offline);
      const entry = itemPin(this.snapshot(head), expected.item);
      this.log(["read", t.request, a.id]);
      return this.sign(message("current", [hash(entry), challenge]));
    });
  }
  // Only the trusted executor may use this return value, immediately, once.
  consume(t: Ticket, a: Proof, sessionProof: string, expected: Intent) {
    return this.transaction(() => {
      requireStrict(hash(expected) === hash(t.request.intent));
      const current = this.take(t, a, sessionProof);
      if (current.policy.offline)
        requireStrict(
          ["vault.ai", "vault.session", "vault.ssh"].includes(
            expected.operation,
          ) && !this.suspension(),
        );
      this.log(["consume", t.request, a.id]);
      return structuredClone(t.request);
    });
  }
  rotate(
    ticket: Ticket,
    approval: Proof,
    sessionProof: string,
    rotation: Rotation,
  ): Change {
    return this.transaction(() => {
      const next = rotation.next;
      requireStrict(ticket.request.mode === "rotate" && next);
      const old = this.take(ticket, approval, sessionProof, next);
      validateRotation(old, rotation);
      const vault = old.policy.operations.includes("vault.manage");
      requireStrict(vault === next.policy.operations.includes("vault.manage"));
      if (vault) {
        const row = this.db
          .prepare("SELECT sealed FROM vault WHERE id=1")
          .get();
        requireStrict(row);
        checkEdit(
          { head: old, sealed: JSON.parse(String(row.sealed)) },
          { head: next, sealed: rotation.sealed },
        );
        this.db
          .prepare("UPDATE vault SET sealed=? WHERE id=1")
          .run(canonical(rotation.sealed));
      }
      for (const proof of rotation.proofs) this.counter(proof);
      for (const f of old.policy.factors)
        if (!next.policy.factors.some((x) => x.id === f.id)) {
          for (const key of [f.id, f.sign, f.wrap])
            this.db.prepare("INSERT OR IGNORE INTO retired VALUES(?)").run(key);
        }
      for (const f of next.policy.factors)
        for (const key of [f.id, f.sign, f.wrap])
          requireStrict(
            !this.db.prepare("SELECT key FROM retired WHERE key=?").get(key),
          );
      const committed = now();
      requireStrict(committed < ticket.request.expires);
      if (old.policy.offline) {
        requireStrict(next.policy.factors.some((f) => f.id === approval.id));
        const lost = this.suspension();
        if (lost)
          requireStrict(!next.policy.factors.some((f) => f.id === lost));
        const r = next.policy.offline!;
        if (hash(r) !== hash(old.policy.offline)) {
          for (const key of [old.policy.offline.key, old.policy.offline.salt])
            this.db.prepare("INSERT OR IGNORE INTO retired VALUES(?)").run(key);
          for (const key of [r.key, r.salt])
            requireStrict(
              !this.db.prepare("SELECT key FROM retired WHERE key=?").get(key),
            );
        }
        this.db
          .prepare("UPDATE recovery SET created=?,suspended=NULL WHERE id=1")
          .run(committed);
      }
      const ack = this.sign(message("commit", [ticket.request, committed]));
      const change = { ticket, approval, rotation, committed, ack };
      this.db
        .prepare("UPDATE state SET head=?,clock=?")
        .run(canonical(next), committed);
      this.db.exec("DELETE FROM pending");
      this.log(["rotate", change]);
      return change;
    });
  }
}
