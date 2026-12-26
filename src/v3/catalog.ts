import {
  canonical,
  additions,
  checkedPin,
  hash,
  pin,
  policy,
  requireStrict,
  type Pin,
  type Sealed,
} from "./strict.js";

export type Catalog = NonNullable<Sealed["catalog"]>;
export type Row = Catalog["entries"][number];
export type Snapshot = { head: Pin; sealed: Sealed };

// Entry policy reconstructs the exact policy at the last write. Every roster
// change requires a fresh seal for every surviving item.
export function itemPolicy(head: Pin["policy"], row: Omit<Row, "sealHash">) {
  return policy({
    ...head,
    operations: ["vault.entry", "id." + row.id],
    revision: row.revision,
    credentialVersion: row.revision,
    previous: row.previous,
  });
}

export function catalog({ head, sealed }: Snapshot) {
  checkedPin(head);
  const p = head.policy,
    c = sealed.catalog;
  requireStrict(
    c &&
      hash(pin(p, sealed)) === hash(head) &&
      p.revision === p.credentialVersion &&
      p.maxSeconds === 60 &&
      p.factors.some((f) => f.kind === "phone") &&
      p.factors.some((f) => f.kind === "fido"),
  );
  let last = "";
  for (const row of c.entries) {
    requireStrict(
      !!row.offlineHash === !!p.offline &&
        row.id > last &&
        row.revision > 1 &&
        row.revision <= p.revision,
    );
    itemPolicy(p, row);
    last = row.id;
  }
  if (p.revision === 1)
    requireStrict(
      c.action === "setup" && c.item === "all" && !c.entries.length,
    );
  else requireStrict(c.action !== "setup");
  return c;
}

export function itemPin(snapshot: Snapshot, id: string): Pin {
  const row = catalog(snapshot).entries.find((x) => x.id === id);
  requireStrict(row);
  return {
    policy: itemPolicy(snapshot.head.policy, row),
    sealHash: row.sealHash,
  };
}

// Only one declared item may change, except for a full roster/keys rotation.
export function checkEdit(before: Snapshot, after: Snapshot) {
  additions(before.head, after.head);
  const previous = hash(before.head);
  const old = catalog(before).entries,
    c = catalog(after),
    p = after.head.policy;
  const index = new Map(c.entries.map((x) => [x.id, x]));
  const updated = (row: Row) =>
    row.revision === p.revision && row.previous === previous;
  if (c.action === "rekey") {
    requireStrict(
      c.item === "all" &&
        c.entries.length === old.length &&
        old.every((x) => {
          const y = index.get(x.id);
          return (
            y &&
            updated(y) &&
            y.sealHash !== x.sealHash &&
            (!p.offline || x.offlineHash !== y.offlineHash)
          );
        }),
    );
  } else {
    const prior = old.find((x) => x.id === c.item),
      row = index.get(c.item);
    requireStrict(
      (!p.offline || hash(p.offline) === hash(before.head.policy.offline)) &&
        c.action !== "setup" &&
        canonical(p.factors) === canonical(before.head.policy.factors) &&
        (c.action === "create" ? !prior : !!prior) &&
        (c.action === "remove"
          ? !row
          : !!row && updated(row) && row.sealHash !== prior?.sealHash) &&
        hash(old.filter((x) => x.id !== c.item)) ===
          hash(c.entries.filter((x) => x.id !== c.item)),
    );
  }
  return c;
}
