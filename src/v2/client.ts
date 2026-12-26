import { profiles } from "../v3/profiles.js";
import { origin } from "../common.js";
import {
  AccessError,
  baseUrl,
  ensure,
  grantProof,
  openGrant,
  post,
  verifyAudit,
  type AuditEvent,
  type Ceremony,
  type DeviceKind,
  type GrantRequest,
  type ItemMetadata,
  type MasterCeremony,
  type MasterStatus,
  type Operation,
  type VaultSummary,
} from "./wire.js";
export {
  AccessError,
  pairingCode,
  verifyAudit,
  type AuditEvent,
  type Ceremony,
  type DeviceKind,
  type GrantRequest,
  type ItemMetadata,
  type Operation,
  type PublicDevice,
  type RecoveryKit,
  type Sensitivity,
  type VaultSummary,
} from "./wire.js";

export type Context = Record<string, string | number | boolean | null>;
export type Tenant = {
  id: string;
  externalId: string;
  name: string;
  createdAt: string;
};
export type ConsumerCredential = {
  consumerId: string;
  consumerSecret: string;
  consumerToken: string;
};
/** The committed outcome behind a single-use receipt from a browser or phone. */
export type VerifiedReceipt = {
  confirmed: true;
  operation: Operation;
  user: string;
  context: Context;
  actor: string;
  head: string;
  completedAt: string;
  vault: VaultSummary;
  items: ItemMetadata[];
  grant?: GrantRequest;
};
export type Grant = GrantRequest & {
  state: "requested" | "approved" | "redeemed" | "revoked" | "expired";
  requestedBy: string;
  approvedBy: string | null;
  expiresAt: string;
  createdAt: string;
};
type Who = { vaultId: string; user: string; context?: Context };
export type ClientOptions = {
  url?: string;
  consumerId?: string;
  consumerSecret?: string;
  consumerToken?: string;
};

/**
 * Server-side client for one registered consumer. Its credential manages
 * tenants, relays ceremonies and reads metadata. It cannot unseal anything:
 * each `Ceremony` it returns must be completed by a person's hardware through
 * `@handrail/access/browser` or the Flutter SDK.
 */
export class AccessClient {
  readonly url: string;
  readonly #authorization: string;
  constructor(options: ClientOptions) {
    this.url = baseUrl(options.url ?? origin);
    const value =
      options.consumerToken ??
      (options.consumerId && options.consumerSecret
        ? options.consumerId + "." + options.consumerSecret
        : "");
    if (!/^[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/.test(value))
      throw new Error(
        "Missing or malformed Handrail Access consumer credential",
      );
    this.#authorization = "Bearer " + value;
  }
  /** Reads the variables injected by Handrail's Secure Access capability. */
  static fromEnv(env: Record<string, string | undefined> = process.env) {
    return new AccessClient({
      url: env.HANDRAIL_ACCESS_URL || undefined,
      consumerId: env.HANDRAIL_ACCESS_CONSUMER_ID?.trim(),
      consumerSecret: env.HANDRAIL_ACCESS_CONSUMER_SECRET?.trim(),
      consumerToken: env.HANDRAIL_ACCESS_CONSUMER_TOKEN?.trim() || undefined,
    });
  }
  get profiles() {
    return profiles(this.url, this.#authorization);
  }
  #post<T>(path: string, body: unknown = {}) {
    return post<T>(this.url, path, body, this.#authorization);
  }
  #begin(
    operation: Operation,
    r: Who & { item?: string; deviceKind?: DeviceKind },
  ) {
    return this.#post<Ceremony>("ceremonies/begin", { ...r, operation });
  }

  readonly master = {
    status: () => this.#post<MasterStatus>("master/status"),
    /** Only an explicitly allowlisted consumer can mint a setup ticket. */
    begin: () => this.#post<MasterCeremony>("master/ceremony/begin"),
  };
  readonly tenants = {
    /** Idempotent for this consumer and external ID. */
    create: (r: { externalId: string; name?: string }) =>
      this.#post<Tenant>("tenants/create", r),
    list: async () =>
      (await this.#post<{ tenants: Tenant[] }>("tenants/list")).tenants,
  };
  readonly vaults = {
    /** Idempotent. One `msp` vault by default; other labels scope later vaults. */
    create: (r: { tenantId: string; scopeLabel?: string; name?: string }) =>
      this.#post<VaultSummary>("vaults/create", r),
    get: (vaultId: string) =>
      this.#post<VaultSummary>("vaults/get", { vaultId }),
    list: async (tenantId: string) =>
      (
        await this.#post<{ vaults: VaultSummary[] }>("vaults/list", {
          tenantId,
        })
      ).vaults,
    onboard: (r: Who) => this.#begin("onboard", r),
    unlock: (r: Who) => this.#begin("unlock", r),
  };
  readonly ceremonies = {
    begin: (
      r: Who & {
        operation: Exclude<Operation, "grant">;
        item?: string;
        deviceKind?: DeviceKind;
      },
    ) => this.#begin(r.operation, r),
    /** Consumes the receipt. Check user, vault, operation and context yourself. */
    verify: (receipt: string) =>
      this.#post<VerifiedReceipt>("receipts/verify", { receipt }),
  };
  readonly devices = {
    /** Ticket for a new key or phone to introduce itself. It gains no access yet. */
    enroll: (r: Who & { kind: Exclude<DeviceKind, "master_escrow"> }) => {
      const { kind, ...rest } = r;
      return this.#begin("join", { ...rest, deviceKind: kind });
    },
    /** Ticket for an existing device to admit a candidate. */
    approve: (r: Who) => this.#begin("enroll", r),
    replace: (r: Who) => this.#begin("replace", r),
    revoke: (r: Who) => this.#begin("revoke", r),
  };
  readonly items = {
    list: async (vaultId: string) => {
      const items: ItemMetadata[] = [];
      let after: string | null = "";
      while (after !== null) {
        const page: { items: ItemMetadata[]; next: string | null } =
          await this.#post("items/list", { vaultId, after });
        items.push(...page.items);
        after = page.next;
      }
      return items;
    },
    put: (r: Who & { item?: string }) => this.#begin("put", r),
    update: (r: Who & { item: string }) => this.#begin("update", r),
    get: (r: Who & { item: string }) => this.#begin("get", r),
    /** One approval can cover up to 200 items. */
    migrate: (r: Who) => this.#begin("migrate", r),
  };
  readonly grants = {
    create: (
      r: Who & {
        item: string;
        audience: string;
        reason: string;
        seconds?: number;
      },
    ) =>
      this.#post<{ grant: GrantRequest; ceremony: Ceremony }>(
        "grants/create",
        r,
      ),
    list: async (vaultId: string) =>
      (await this.#post<{ grants: Grant[] }>("grants/list", { vaultId }))
        .grants,
    revoke: (grantId: string, user: string) =>
      this.#post<{ grantId: string; state: "revoked" }>("grants/revoke", {
        grantId,
        user,
      }),
    /** Single use. `token` is the value a person's device returned on approval. */
    redeem: async (r: { token: string; audience: string }) => {
      const [grantId, secret, extra] = r.token.split(".");
      ensure(grantId && secret && !extra, "invalid_grant", 400);
      const out = await this.#post<{
        vaultId: string;
        grant: Omit<GrantRequest, "reason">;
        box: string;
      }>("grants/redeem", {
        grantId,
        audience: r.audience,
        proof: await grantProof(secret),
      });
      const value = await openGrant(out.vaultId, out.grant, secret, out.box);
      return {
        vaultId: out.vaultId,
        item: out.grant.item,
        version: out.grant.version,
        value: Buffer.from(value.buffer),
      };
    },
  };
  readonly recovery = {
    exportKit: (r: Who) => this.#begin("export", r),
    /** Legacy escrow vaults only. New vaults use the surviving everyday factor. */
    recover: (r: Who) => this.#begin("recover", r),
  };
  readonly audit = {
    page: (r: { vaultId: string; after?: number; limit?: number }) =>
      this.#post<{ events: AuditEvent[]; head: string; sequence: number }>(
        "audit",
        r,
      ),
    /** Read the whole chain and verify it against the reported head. */
    verified: async (vaultId: string) => {
      const events: AuditEvent[] = [];
      let head = "";
      for (;;) {
        const page = await this.audit.page({
          vaultId,
          after: events.length,
          limit: 500,
        });
        head = await verifyAudit(page.events, head);
        events.push(...page.events);
        if (events.length >= page.sequence) {
          ensure(head === page.head, "audit_chain_broken");
          return { events, head };
        }
        ensure(page.events.length, "audit_chain_broken");
      }
    },
  };
}

/** For Handrail Manager. Holds the platform token, never a consumer's vault. */
export class PlatformClient {
  readonly url: string;
  readonly #authorization: string;
  constructor(options: { url?: string; platformToken: string }) {
    this.url = baseUrl(options.url ?? origin);
    if (!options.platformToken) throw new Error("Missing platform token");
    this.#authorization = "Bearer " + options.platformToken;
  }
  #post<T>(path: string, body: unknown = {}) {
    return post<T>(this.url, "consumers/" + path, body, this.#authorization);
  }
  /** Returns the secret once. Fails with 409 if the external ID exists. */
  register(r: { externalId: string; name: string; origins?: string[] }) {
    return this.#post<ConsumerCredential>("register", r);
  }
  rotate(r: { consumerId: string; overlapSeconds?: number }) {
    return this.#post<ConsumerCredential>("rotate", r);
  }
  disable(consumerId: string) {
    return this.#post<{ consumerId: string; enabled: false }>("disable", {
      consumerId,
    });
  }
  async list() {
    return (
      await this.#post<{
        consumers: {
          consumerId: string;
          externalId: string;
          name: string;
          origins: string[];
          enabled: boolean;
        }[];
      }>("list")
    ).consumers;
  }
}
