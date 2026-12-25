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
    const entry = itemPin({ head: this.state(), sealed }, id);
    return this.sign(message("current", [hash(entry), challenge]));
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
      requireStrict(next || !p.operations.includes("vault.manage"));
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
  // Only the trusted executor may use this return value, immediately, once.
  consume(t: Ticket, a: Proof, sessionProof: string, expected: Intent) {
    return this.transaction(() => {
      requireStrict(hash(expected) === hash(t.request.intent));
      this.take(t, a, sessionProof);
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
