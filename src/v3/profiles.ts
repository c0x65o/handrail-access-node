import { z } from "zod";
import { baseUrl } from "../v2/wire.js";
import {
  enc,
  sha,
  StrictRelay,
  requireStrict,
  hash,
  scope,
  now,
  message,
  signature,
} from "./strict.js";

const label = z.string().regex(/^[a-zA-Z0-9_.-]{1,128}$/);
const identity = z.strictObject({
  app: label,
  tenant: label,
  organization: label,
  account: label,
  actor: label,
});
export type ProfileIdentity = z.infer<typeof identity>;
const digest = z.string().regex(/^[\w-]{43}$/);
const status = z.discriminatedUnion("state", [
  z.strictObject({
    profile: z.literal("dual.1"),
    state: z.literal("available"),
    id: z.uuid().optional(),
  }),
  z.strictObject({
    profile: z.literal("dual.1"),
    state: z.literal("pending"),
    id: z.uuid(),
  }),
  z.strictObject({
    profile: z.literal("dual.1"),
    state: z.literal("linked"),
    id: z.uuid(),
    binding: digest,
    heartbeat: z.unknown().optional(),
  }),
]);
const invitation = z.strictObject({
  id: z.uuid(),
  ticket: digest,
  expires: z.iso.datetime(),
});
const preview = z.strictObject({
  id: z.uuid(),
  identity,
  consumer: z.string().min(1).max(512),
});
async function request(
  url: string,
  authorization: string,
  path: string,
  body: unknown,
) {
  const response = await fetch(baseUrl(url) + "/v3/profiles/" + path, {
    method: "POST",
    headers: { authorization, "content-type": "application/json" },
    body: JSON.stringify(body),
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok)
    throw Error("Access profile " + path + " failed (" + response.status + ")");
  return response.json();
}
export function profiles(url: string, authorization: string) {
  return {
    async status(key: ProfileIdentity) {
      return status.parse(
        await request(url, authorization, "status", identity.parse(key)),
      );
    },
    async invite(key: ProfileIdentity) {
      return invitation.parse(
        await request(url, authorization, "invite", identity.parse(key)),
      );
    },
  };
}
// Use an independently pinned broker origin. Confirm identity locally and
// durably save a fresh nonce() before claim. This does not enroll a factor.
export function workstationInvitation(url: string, ticket: string) {
  const auth = "Bearer invite." + digest.parse(ticket);
  return {
    async inspect() {
      return preview.parse(await request(url, auth, "inspect", {}));
    },
    async claim(id: string, binding: string, secret: string) {
      const result = z.strictObject({ id: z.uuid() }).parse(
        await request(url, auth, "claim", {
          id: z.uuid().parse(id),
          binding: digest.parse(binding),
          credentialHash: enc(sha(digest.parse(secret))),
        }),
      );
      requireStrict(result.id === id);
      return profileRelay(url, secret);
    },
  };
}
export function profileRelay(url: string, secret: string) {
  return new StrictRelay(url, "Bearer profile." + digest.parse(secret));
}

type Scope = z.infer<typeof scope>;
const pulse = z.strictObject({
  binding: digest,
  scope,
  time: z.int().positive(),
  report: z.record(z.string(), z.unknown()).nullable(),
  proof: z.string().max(128),
});
export function profileTarget(key: ProfileIdentity) {
  return "device." + hash(identity.parse(key));
}
function validateScope(key: ProfileIdentity, id: string, s: Scope) {
  scope.parse(s);
  requireStrict(
    s.target === profileTarget(key) &&
      s.app === key.app &&
      s.tenant === key.tenant &&
      s.resource === key.organization + "." + z.uuid().parse(id) &&
      s.audience === key.app + ".dual.1" &&
      s.targetKey !== s.updateKey,
  );
}
// Signed public state for UI only. A routing record cannot authorize a
// device or replace the independent checkpoint on any trusted client.
export function verifyProfileHeartbeat(
  key: ProfileIdentity,
  linked: { id: string; binding: string; heartbeat?: unknown },
) {
  const p = pulse.parse(linked.heartbeat);
  validateScope(key, linked.id, p.scope);
  requireStrict(
    linked.binding === p.binding &&
      hash(p.scope) === p.binding &&
      p.time <= now() &&
      now() - p.time < 60,
  );
  signature(
    p.scope.targetKey,
    message("access.profile.status", [
      p.binding,
      p.time,
      p.report ?? "unpaired",
    ]),
    p.proof,
  );
  return { observed: p.time, report: p.report };
}
export async function publishProfileHeartbeat(
  url: string,
  secret: string,
  s: Scope,
  report: Record<string, unknown> | null,
  sign: (bytes: Buffer) => string,
) {
  const binding = hash(scope.parse(s)),
    time = now();
  const bytes = message("access.profile.status", [
    binding,
    time,
    report ?? "unpaired",
  ]);
  const proof = sign(bytes);
  signature(s.targetKey, bytes, proof);
  z.strictObject({ ok: z.literal(true) }).parse(
    await request(
      url,
      "Bearer profile." + digest.parse(secret),
      "heartbeat",
      pulse.parse({ binding, time, scope: s, report, proof }),
    ),
  );
}

// Called inside the independently distributed client with local authority
// keys. Neither the browser nor the broker chooses a target or updater key.
export function workstationScope(
  input: z.infer<typeof preview>,
  targetKey: string,
  updateKey: string,
) {
  const { id, identity: key } = preview.parse(input);
  const s = scope.parse({
    app: key.app,
    audience: key.app + ".dual.1",
    tenant: key.tenant,
    resource: key.organization + "." + id,
    target: profileTarget(key),
    targetKey,
    updateKey,
  });
  validateScope(key, id, s);
  return s;
}
