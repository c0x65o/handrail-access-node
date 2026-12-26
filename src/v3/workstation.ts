// Installed, independent workstation process. Never run on a serving backend.
import {
  createECDH,
  randomBytes,
  createCipheriv,
  createDecipheriv,
  hkdfSync,
} from "node:crypto";
import { catalog, checkEdit, type Snapshot } from "./catalog.js";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { parseAuthenticatorData } from "@simplewebauthn/server/helpers";
import {
  canonical,
  checkedPin,
  dec,
  enc,
  hash,
  message,
  nonce,
  pin,
  policy,
  requireStrict,
  review,
  rp,
  sha,
  signature,
  verifyFactor,
  type Factor,
  type Intent,
  type Pin,
  type Policy,
  type Proof,
  type Sealed,
  type Ticket,
} from "./strict.js";

function encrypt(key: Buffer, aad: Buffer, value: Buffer) {
  const iv = randomBytes(12),
    cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  return enc(
    Buffer.concat([
      iv,
      cipher.update(value),
      cipher.final(),
      cipher.getAuthTag(),
    ]),
  );
}
function decrypt(key: Buffer, aad: Buffer, data: string) {
  const bytes = dec(data),
    cipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12));
  cipher.setAAD(aad);
  cipher.setAuthTag(bytes.subarray(-16));
  return Buffer.concat([
    cipher.update(bytes.subarray(12, -16)),
    cipher.final(),
  ]);
}
function withKey<T>(shared: Buffer, aad: Buffer, fn: (k: Buffer) => T) {
  const key = Buffer.from(
    hkdfSync("sha256", shared, sha(aad), "access.owner.3", 32),
  );
  try {
    return fn(key);
  } finally {
    shared.fill(0);
    key.fill(0);
  }
}
export function sealLocal(trustedPolicy: Policy, value: Buffer): Sealed {
  const p = policy(trustedPolicy),
    policyHash = hash(p),
    root = randomBytes(32);
  requireStrict(value.length > 0 && value.length <= 48000);
  try {
    const wraps = p.factors.map((f) => {
      const e = createECDH("prime256v1"),
        ephemeral = enc(e.generateKeys());
      const aad = message("wrap", [policyHash, f.id, ephemeral]);
      return {
        id: f.id,
        ephemeral,
        box: withKey(e.computeSecret(dec(f.wrap)), aad, (k) =>
          encrypt(k, aad, root),
        ),
      };
    });
    return {
      policyHash,
      wraps,
      box: encrypt(root, message("data", policyHash), value),
    };
  } finally {
    root.fill(0);
  }
}

type UsbReply = {
  id: string;
  sign?: string;
  secret?: string;
  client: string;
  auth: string;
  signature: string;
  kind: "fido";
};
export type Confirm = (signedIntent: string) => boolean;
export class InstalledFido {
  constructor(
    private confirm: Confirm,
    private python: string,
    // Installed GUI supplies the key PIN through a private pipe, never argv.
    // Return null for built-in UV only. Omitting the callback preserves CLI use.
    private localPin?: () => string | null,
  ) {}
  protected usb(input: object): UsbReply {
    requireStrict(this.python.startsWith("/"));
    return JSON.parse(
      execFileSync(
        this.python,
        ["-I", fileURLToPath(new URL("../../bin/owner.py", import.meta.url))],
        {
          input: JSON.stringify(
            this.localPin ? { ...input, pin: this.localPin() } : input,
          ),
          timeout: 120000,
          stdio: ["pipe", "pipe", "inherit"],
        },
      ).toString(),
    );
  }
  private evaluate(
    f: Pick<Factor, "id" | "sign">,
    action: "derive" | "offline",
  ) {
    const challenge = nonce();
    const a = this.usb({ action, id: f.id, challenge });
    const auth = dec(a.auth),
      client = dec(a.client);
    requireStrict(
      a.kind === "fido" &&
        a.id === f.id &&
        a.secret &&
        auth[32] === 133 &&
        auth.subarray(0, 32).equals(sha(rp)) &&
        parseAuthenticatorData(auth).extensionsData &&
        client.equals(
          Buffer.from(
            JSON.stringify({
              type: "webauthn.get",
              challenge,
              origin: "https://" + rp,
              crossOrigin: false,
            }),
          ),
        ),
    );
    signature(f.sign, Buffer.concat([auth, sha(client)]), a.signature);
    return dec(a.secret, 32);
  }
  private derive(f: Pick<Factor, "id" | "sign">) {
    const key = createECDH("prime256v1"),
      secret = this.evaluate(f, "derive");
    try {
      key.setPrivateKey(secret);
      return key;
    } finally {
      secret.fill(0);
    }
  }
  /** Private installed-client boundary. The caller must erase the result. */
  offlineSecret(f: Pick<Factor, "id" | "sign">, description: string) {
    requireStrict(this.confirm(description) === true);
    return this.evaluate(f, "offline");
  }
  attestRecipient(
    f: Factor,
    scope: Pin["policy"]["scope"],
    parent: string,
    salt: string,
    key: string,
  ) {
    requireStrict(f.kind === "fido");
    const body = message("offline.enroll", [scope, parent, f.id, salt, key]);
    requireStrict(this.confirm(body.toString()) === true);
    const proof = this.assert(f, body);
    requireStrict(proof.kind === "fido");
    return proof;
  }
  enroll(): Factor {
    requireStrict(
      this.confirm("Create a new Access owner USB credential") === true,
    );
    const { id, sign } = this.usb({ action: "create" });
    requireStrict(sign);
    return {
      id,
      sign,
      kind: "fido",
      wrap: enc(this.derive({ id, sign }).getPublicKey()),
    };
  }
  private factor(local: Pin, id: string) {
    const f = checkedPin(local).policy.factors.find(
      (f) => f.id === id && f.kind === "fido",
    );
    requireStrict(f);
    return f;
  }
  private assert(f: Factor, body: Buffer): Proof {
    const a = this.usb({
      action: "assert",
      id: f.id,
      challenge: enc(sha(body)),
    });
    verifyFactor(f, body, a);
    return a;
  }
  pair(local: Pin, id: string): Proof {
    const f = this.factor(local, id),
      body = message("pair", local);
    requireStrict(
      this.confirm(body.toString()) === true &&
        enc(this.derive(f).getPublicKey()) === f.wrap,
    );
    return this.assert(f, body);
  }
  approveVault(
    before: Snapshot,
    id: string,
    t: Ticket,
    draft: Snapshot,
  ): Proof {
    const change = checkEdit(before, draft);
    review(before.head, t, draft.head);
    requireStrict(
      this.confirm(
        canonical([
          change.action,
          change.item,
          draft.head.policy.scope,
          hash(draft.head),
        ]),
      ) === true,
    );
    return this.approve(before.head, id, t, draft.head);
  }
  approveAction(
    before: Snapshot,
    id: string,
    t: Ticket,
    expected: Intent,
  ): Proof {
    requireStrict(
      before.head.policy.offline &&
        t.request.mode === "execute" &&
        hash(t.request.intent) === hash(expected),
    );
    if (expected.operation !== "vault.suspend")
      requireStrict(
        catalog(before).entries.some(
          (row) =>
            row.id === expected.item && row.revision === expected.version,
        ),
      );
    return this.approve(before.head, id, t);
  }
  approve(local: Pin, id: string, t: Ticket, locallyPreparedNext?: Pin): Proof {
    const f = this.factor(local, id),
      body = message("approve", t.request);
    requireStrict(this.confirm(review(local, t, locallyPreparedNext)) === true);
    const a = this.assert(f, body);
    review(local, t, locallyPreparedNext);
    return a;
  }
  open(
    local: Pin,
    id: string,
    s: Sealed,
    freshness: (challenge: string) => string,
  ) {
    const f = this.factor(local, id);
    requireStrict(hash(pin(local.policy, s)) === hash(local));
    const started = Date.now(),
      timer = performance.now(),
      challenge = nonce();
    const body = message("current", [hash(local), challenge]);
    signature(local.policy.scope.targetKey, body, freshness(challenge));
    const live = () =>
      requireStrict(
        Date.now() >= started &&
          Date.now() - started < 60000 &&
          performance.now() - timer < 60000,
      );
    live();
    requireStrict(this.confirm(canonical(["open", local])) === true);
    live();
    const key = this.derive(f);
    live();
    requireStrict(enc(key.getPublicKey()) === f.wrap);
    const w = s.wraps.find((x) => x.id === id)!,
      aad = message("wrap", [s.policyHash, id, w.ephemeral]);
    const root = withKey(key.computeSecret(dec(w.ephemeral)), aad, (k) =>
      decrypt(k, aad, w.box),
    );
    try {
      return decrypt(root, message("data", s.policyHash), s.box);
    } finally {
      root.fill(0);
    }
  }
}
