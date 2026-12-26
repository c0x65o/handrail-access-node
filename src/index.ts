import { randomBytes } from "node:crypto";
import {
  challenge,
  check,
  digest,
  origin,
  token,
  wrapMobile,
  seal,
  open,
  decode,
  wrapContext,
  type Device,
  type Action,
  type Proof,
} from "./common.js";
import { baseUrl } from "./v2/wire.js";
export * from "./common.js";
export * from "./v2/client.js";
export type {
  MasterStatus,
  MasterCeremony,
  MasterRegistration,
} from "./v2/wire.js";
export interface Signer {
  id: string;
  sign(message: string): Promise<{ proof: Proof; key?: Buffer }>;
}
export interface Enrollment extends Signer {
  wrap(project: string, root: Buffer): Promise<Device>;
}
export type Receipt = {
  head: string;
  output: {
    device?: Device;
    box?: string;
    audit?: import("./common.js").Event[];
    devices?: string[];
  };
};
export class Access {
  readonly url: string;
  constructor(
    readonly project: string,
    url = origin,
  ) {
    this.url = baseUrl(url);
  }
  private async post(path: string, data: unknown) {
    const res = await fetch(this.url + "/v1/" + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "error",
      body: JSON.stringify(data),
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) throw Error("Access failed (" + res.status + ")");
    return await res.json();
  }
  async approve(
    actor: Signer,
    action: Action,
    additional?: Signer,
    bootstrap?: string,
  ) {
    const nonce: string = (await this.post("challenge", {})).nonce;
    const msg = challenge(this.project, nonce, actor.id, action);
    const { proof, key } = await actor.sign(msg);
    const proofs = [proof];
    try {
      if (additional) {
        const other = await additional.sign(msg);
        other.key?.fill(0);
        proofs.push(other.proof);
      }
      const receipt: Receipt = await this.post("execute", {
        project: this.project,
        nonce,
        actor: actor.id,
        action,
        proofs,
        bootstrap,
      });
      const device = receipt.output.device;
      const root =
        device && key
          ? open(key, wrapContext(this.project, actor.id), device.wrap)
          : undefined;
      return { ...receipt, root };
    } finally {
      key?.fill(0);
    }
  }
  async provision(master: Enrollment, daily: Enrollment, bootstrap?: string) {
    const root = randomBytes(32);
    try {
      return await this.approve(
        master,
        {
          op: "provision",
          master: await master.wrap(this.project, root),
          daily: await daily.wrap(this.project, root),
        },
        daily,
        bootstrap,
      );
    } finally {
      root.fill(0);
    }
  }
  async onboard(
    master: Enrollment,
    daily: Enrollment,
    bootstrap: string,
    item: string,
    value: Buffer,
  ) {
    await this.provision(master, daily, bootstrap);
    return this.put(daily, item, value);
  }
  async put(actor: Signer, item: string, value: Buffer) {
    const { root } = await this.approve(actor, { op: "unlock" });
    check(root);
    try {
      return await this.approve(actor, {
        op: "put",
        item,
        box: seal(root, this.project + "/item/" + item, value),
      });
    } finally {
      root.fill(0);
    }
  }
  async unseal(actor: Signer, item: string) {
    const { root, output } = await this.approve(actor, { op: "read", item });
    check(root && output.box);
    try {
      return open(root, this.project + "/item/" + item, output.box);
    } finally {
      root.fill(0);
    }
  }
  async lifecycle(
    master: Signer,
    op: "spare" | "replace" | "recover" | "enroll",
    next: Enrollment,
    target?: string,
  ) {
    const { root } = await this.approve(master, { op: "unlock" });
    check(root);
    try {
      const d = await next.wrap(this.project, root);
      if (op === "replace") {
        check(target);
        return await this.approve(master, { op, target, next: d }, next);
      }
      return await this.approve(master, { op, next: d }, next);
    } finally {
      root.fill(0);
    }
  }
  revoke(master: Signer, target: string, op: "revoke" | "offboard" = "revoke") {
    return this.approve(master, { op, target });
  }
  audit(actor: Signer) {
    return this.approve(actor, { op: "audit" });
  }
  async grant(actor: Signer, item: string, audience: string, seconds = 60) {
    const plain = await this.unseal(actor, item),
      secret = token();
    try {
      const box = seal(
        decode(secret),
        this.project + "/grant/" + item + "/" + audience,
        plain,
      );
      await this.approve(actor, {
        op: "grant",
        item,
        audience,
        seconds,
        hash: digest(digest(secret)),
        box,
      });
      return secret;
    } finally {
      plain.fill(0);
    }
  }
  async redeem(item: string, audience: string, secret: string) {
    const { output } = (await this.post("redeem", {
      project: this.project,
      item,
      audience,
      secret: digest(secret),
    })) as Receipt;
    check(output.box);
    return open(
      decode(secret),
      this.project + "/grant/" + item + "/" + audience,
      output.box,
    );
  }
}

// The pairing channel carries public material only. Confirm the fingerprint
// on the physical phone before authorizing the operation with the master.
export function mobileEnrollment(
  publicKey: string,
  agreement: string,
  respond: (message: string) => Promise<string>,
): Enrollment {
  return {
    id: digest([publicKey, agreement]),
    async wrap(project, root) {
      return wrapMobile(project, publicKey, agreement, root);
    },
    async sign(message) {
      return { proof: { signature: await respond(message) } };
    },
  };
}
export {
  workstationInvitation,
  workstationScope,
  profileTarget,
  verifyProfileHeartbeat,
  publishProfileHeartbeat,
  profileRelay,
  type ProfileIdentity,
} from "./v3/profiles.js";
