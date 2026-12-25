// Local independent custodian. No server, browser, general signing or reset action.
// FD 3 carries a protected local configuration, never a handoff from the relay.
import { createPrivateKey, createPublicKey } from "node:crypto";
import {
  openSync,
  closeSync,
  readFileSync,
  readSync,
  writeSync,
} from "node:fs";
import { isatty } from "node:tty";
import {
  canonical,
  hash,
  enc,
  dec,
  requireStrict as check,
  StrictRelay,
  possession,
} from "@handrail/access/strict";
import { setup, OwnerVault, catalog } from "@handrail/access/vault";
import { InstalledFido } from "@handrail/access/workstation";
import { StrictTarget } from "@handrail/access/target";

function confirm(text) {
  const fd = openSync("/dev/tty", "r+");
  try {
    check(isatty(fd));
    writeSync(
      fd,
      text + "\nCompare all fields on independent equipment. Type APPROVE: ",
    );
    const buf = Buffer.alloc(32);
    return buf.subarray(0, readSync(fd, buf)).toString() === "APPROVE\n";
  } finally {
    closeSync(fd);
  }
}

async function run() {
  process.umask(0o077);
  const action = process.argv[2];
  const input = JSON.parse(readFileSync(0, "utf8"));
  const config = JSON.parse(readFileSync(3, "utf8"));
  const key = createPrivateKey(readFileSync(config.targetKeyFile));
  const pub = createPublicKey(key).export({ format: "jwk" });
  check(pub.crv === "P-256");
  const scope = {
    ...config.scope,
    targetKey: enc(
      Buffer.concat([Buffer.from([4]), dec(pub.x, 32), dec(pub.y, 32)]),
    ),
  };
  if (action === "prepare") {
    const device = new InstalledFido(confirm, config.python);
    const phone = input.factor;
    check(
      phone.kind === "phone" &&
        phone.id === hash(["phone", phone.sign, phone.wrap]),
    );
    check(confirm(canonical({ scope, phone })));
    const usb = device.enroll();
    const draft = setup(scope, [usb, phone]);
    const fingerprint = hash(draft.head);
    check(
      confirm(
        canonical({ scope, fingerprint, factors: draft.head.policy.factors }),
      ),
    );
    const usbProof = device.pair(draft.head, usb.id);
    return { draft, usbProof, fingerprint };
  }
  check(action === "provision");
  const { draft, usbProof, phoneProof, fingerprint } = input;
  const { head, sealed } = draft;
  check(
    catalog(draft).action === "setup" &&
      hash(head.policy.scope) === hash(scope) &&
      hash(head) === fingerprint,
  );
  const proofs = [usbProof, phoneProof];
  possession(head, head.policy.factors, proofs);
  check(
    confirm(canonical({ scope, fingerprint, factors: head.policy.factors })),
  );
  const db = new StrictTarget(config.state, key);
  try {
    const vault = new OwnerVault(
      db,
      new StrictRelay(
        config.origin,
        "Bearer " + readFileSync(4, "utf8").trim(),
      ),
    );
    await vault.provision(fingerprint, draft, proofs);
    check(hash((await vault.current()).head) === fingerprint);
    return { head, sealed, proofs, ack: db.freshness(fingerprint) };
  } finally {
    db.close();
  }
}
run()
  .then((x) => process.stdout.write(canonical(x) + "\n"))
  .catch(() => {
    process.stderr.write(
      "Vault setup not confirmed. Inspect the local state and original setup before continuing.\n",
    );
    process.exitCode = 1;
  });
