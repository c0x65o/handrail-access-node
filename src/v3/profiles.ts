import { z } from "zod";
import { baseUrl } from "../v2/wire.js";
import { enc, sha, StrictRelay, requireStrict } from "./strict.js";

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
      const result = z
        .strictObject({ id: z.uuid() })
        .parse(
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
