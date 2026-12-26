# @handrail/access

Node.js and browser clients for the [Handrail Access broker](https://github.com/c0x65o/handrail-access).
This package also includes the trusted workstation CLI. The [Flutter plugin](https://github.com/c0x65o/handrail-access-flutter) lives separately.

## Strict owner v3 with offline recovery

For a new `dual.1` vault choose the biometric phone by default or the single
paired UV/PRF USB key online. Offline recovery requires both the same USB
credential and a unique recovery password of at least 16 characters. There
is no master, grant, ordinary browser path or automatic legacy fallback.

The installed workstation uses `@handrail/access/workstation` and
`@handrail/access/vault`. Use `InstalledFido(confirm, absolutePython, localPin)`
with a trusted native confirmation and local PIN callback. Enroll once with
`enrollRecovery` and `setupDual`. Verify the independent pin before using
`OwnerVault.currentDual`. Each `edit` prepares separate online and offline
ciphertext. Only the independent executor runs `StrictTarget`. Use
`OwnerVault.backup` and `StrictTarget.acceptBackup` for unattended export,
then `inspectOffline` and `readOffline` for local read-only recovery.
The public synthetic vector is in `test/support/offline.json`, with its
separate test checkpoint in `test/support/checkpoint.json`.

Follow the [portable contract](https://github.com/c0x65o/handrail-access/blob/main/DUAL.md)
for independent pins, trusted installation, lifecycle and old-copy limits.
The other profiles below remain separate for existing accounts.

## Install

Use Node.js 22.18 or newer. Set `SDK_SHA` to the reviewed 40-character commit SHA.
Keep development dependencies available for the TypeScript build during Git installation.
Commit the resulting lockfile.

```sh
npm install "git+https://github.com/c0x65o/handrail-access-node.git#$SDK_SHA"
```

## How v2 works

| Term | Meaning |
| --- | --- |
| Consumer | A registered app backend, such as an MSP product. Holds a consumer credential. |
| Tenant | One customer of a consumer, unique per consumer and external ID. |
| Vault | A random 32-byte root key and its items. Each tenant has one `msp` vault by default. Other scope labels, such as `company:42`, create separate vaults. |
| Device | `fido2_prf` security key, `mobile_ecdh` phone, or the global `master_escrow` key. |
| Ceremony | One approval. Your backend begins it, and a person's device finishes it with a ticket valid for ten minutes. |
| Receipt | A one-use string from a finished ceremony that your backend exchanges for the committed result. |

The person's browser or phone creates the root and wraps it to their security key, their confirmed phone, and the public key of the offline global master. The broker refuses a vault without the master's wrap. The master itself stays in storage.

**A consumer credential can never unseal a vault its owner has set up.** It creates tenants and vaults, begins ceremonies, lists item metadata, manages grant requests and reads the audit trail for its own tenants. Ciphertext and wrapped keys are released only after an enrolled device signs that exact request. Opening them also needs that device.

## Consumer setup

Handrail Manager registers each consumer with the platform token, then injects:

| Variable | Value |
| --- | --- |
| `HANDRAIL_ACCESS_URL` | Broker origin |
| `HANDRAIL_ACCESS_CONSUMER_ID` | Consumer UUID |
| `HANDRAIL_ACCESS_CONSUMER_SECRET` | 43-character secret, server only |
| `HANDRAIL_ACCESS_CONSUMER_TOKEN` | Optional replacement for the pair: `<id>.<secret>` |

```ts
import { PlatformClient } from "@handrail/access";
const platform = new PlatformClient({ platformToken });
await platform.register({ externalId: projectId, name, origins: ["https://app.example.com"] });
await platform.rotate({ consumerId, overlapSeconds: 86400 }); // the old secret works during the overlap
await platform.disable(consumerId); // also stops open vault tickets
```

The secret is returned once and stored only as a hash. `origins` limits which pages can finish this consumer's ceremonies. Leave it empty to allow every related origin. Requests authenticate with `Authorization: Bearer <id>.<secret>`. The broker refuses that header from any browser.

## Backend: `@handrail/access`

```ts
import { AccessClient } from "@handrail/access";
const access = AccessClient.fromEnv();
const tenant = await access.tenants.create({ externalId: msp.id, name: msp.name });
const vault = await access.vaults.create({ tenantId: tenant.id });
const who = { vaultId: vault.id, user: user.id };

// Return these to the signed-in owner's phone and browser.
const forPhone = await access.devices.enroll({ ...who, kind: "mobile_ecdh" });
const forBrowser = await access.vaults.onboard({ ...who, context: { msp: msp.id } });

// Later, with the receipt the browser sent back:
const done = await access.ceremonies.verify(receipt);
if (done.operation !== "onboard" || done.user !== user.id || done.vault.id !== vault.id) throw new Error("mismatch");
```

Check your own user, vault, operation and `context` on every receipt. `context` is what you passed when you began, so bind record IDs and revisions there.

| Group | Methods |
| --- | --- |
| `tenants` | `create`, `list` |
| `vaults` | `create`, `get`, `list`, `onboard`*, `unlock`* |
| `ceremonies` | `begin`*, `verify` |
| `devices` | `enroll`* (new device joins), `approve`* (existing device admits it), `replace`*, `revoke`* |
| `items` | `list`, `put`*, `update`*, `get`*, `migrate`* |
| `grants` | `create`, `list`, `revoke`, `redeem` |
| `recovery` | `exportKit`*, `recover`* |
| `audit` | `page`, `verified` |

Methods marked * return a ceremony for a person's device to finish.

## Browser: `@handrail/access/browser`

Plain ES modules with no dependencies. The page must be on a related origin and use a hardware FIDO2 key with PRF. Synced passkeys are refused.

```ts
import * as access from "@handrail/access/browser";
const { receipt, unlocked } = await access.onboardVault(ceremony, {
  label: "Daily key",
  masterId, // recommended: pin the global master's ID
  confirmDevice: (device, code) => askPerson(`Does your phone show ${code}?`),
});
await access.migrateItem(migrateCeremony, items, { vault: unlocked }); // up to 200 items, one touch
unlocked.lock();
const { value } = await access.unsealItem(getCeremony, "firewall-1");
const { token } = await access.approveGrant(grantCeremony); // for the requesting backend only
await access.downloadRecoveryKit(exportCeremony);
```

Also exported: `registerFidoKey`, `assertFidoKey`, `unlockVault`, `sealItem`, `joinWithFidoKey`, `waitForDevice`, `refreshCeremony`, `revokeDevice`, `exportRecoveryKit`, `openRecoveryKit`, `pairingCode`, `isSupported`. Device enrollment and replacement are methods on an unlocked vault. PRF output is only ever a non-extractable `CryptoKey`.

The code comparison is the protection against a substituted device. Always ask a person to compare it. `joinWithFidoKey` also takes `confirmExisting`, required when the vault already has devices. Ask "Did you set up this device?" for each one. Security keys have no screen, and whoever enrolled a key chose its label. A first-time owner should see none.

### Trust limits

- The SDKs call the broker directly at a pinned origin. Set `url` only from configuration you ship, never from a response, and do not proxy these calls. Whoever answers them could substitute a vault root for new items.
- There is no key attestation, so the broker cannot tell a software key from hardware at first setup. Someone holding a consumer credential could set up a vault **before** its owner does. They cannot do this to a vault that is already set up. After setup, show the owner the vault's device list, and treat an unexpected `already_onboarded` as an incident.
- A compromised page can misuse a vault while it is unlocked. Serve these pages with a strict content security policy.

## Global master (once)

Register once before onboarding any v2 vault. Browser and workstation
registration share a permanent lock. There is no API to replace this key.

### Browser enrollment

No terminal or checkout is required for the operator. Configure the broker's
`ACCESS_MASTER_BOOTSTRAP_CONSUMERS` with the trusted consumer UUID or external
ID and `ACCESS_RELATED_ORIGINS` with the exact HTTPS page origin. Use a trusted
browser and page with a single dedicated roaming FIDO2 key supporting resident
credentials, user verification and PRF.

On the server, restrict the begin endpoint to the authorized owner and protect
it against CSRF. Check `await access.master.status()` to display the current ID
or offer enrollment. On explicit setup, return only `await access.master.begin()`
with `Cache-Control: no-store`. Treat this ten-minute ticket as sensitive. Keep
consumer credentials, bootstrap and platform tokens off the page.

```ts
import { registerMaster, downloadMasterEscrow } from "@handrail/access/browser";
import type { MasterCeremony } from "@handrail/access/browser";

async function enrollColdKey(ceremony: MasterCeremony) {
  const result = await registerMaster(ceremony);
  downloadMasterEscrow(result);
  return result.id;
}
```

Call from a user gesture. The page creates the resident credential, obtains a
verified assertion and tests the PRF-sealed agreement key before submission.
The browser handles transient key material. Only public records and the sealed
key box enter the download. Trust all scripts on the enrollment page. Do not
store the ticket, PRF or private key in browser storage or logs.

Save `master.escrow.json` securely offline. Compare the returned ID against
server status and pin it, then disconnect the key. On a lost response or
`409 master_already_registered`, refresh status before any further action.
Investigate an unexpected ID. A registered master cannot be overwritten.
This is the v2 escrow workflow. Strict owner v3 has no master.

### Workstation alternative

Use a trusted, isolated workstation with one cold-storage FIDO2 key and the setup from [First use](#first-use-on-a-trusted-workstation).

```sh
read -rs -p 'Production ACCESS_BOOTSTRAP> ' ACCESS_BOOTSTRAP; export ACCESS_BOOTSTRAP
node "$access_cli" master-register
unset ACCESS_BOOTSTRAP
```

Keep `master.credential.json` and `master.escrow.json` with your offline records, give consumers the printed ID to pin, and return the key to storage. If an owner loses every daily device, have them join a new one, begin `recovery.recover`, and run `vault-recover` with that ticket. It asks for the code on the new device, then retires every other daily device and grant. `vault-offline kit.json <item>` opens an item from a recovery kit without the broker.

The broker proves that a wrap for the registered master is present. It cannot prove that a malicious client wrapped the real root, so test a recovery kit with the master before relying on escrow.

## v1

Production uses the auto-generated Handrail Access hostname in src/v2/wire.ts. There is no web administration, control-plane API, remote signer or default user. An empty database requires a bootstrap secret and two signed authorizations to establish the first project. After that the first master credential must co-sign every new project. All approved devices in a project can read all its items. Use separate projects for separate trust boundaries.

### First use on a trusted workstation

Use Node 24, Python 3.11+, a local interactive terminal and two distinct USB FIDO2 keys with PIN/user verification and hmac-secret (PRF). Use an isolated workstation, independent of consumer apps. Do not expose bootstrap or the database key to Warden. From a reviewed checkout:

```sh
npm ci --include=dev
python3 -m venv ~/.access-tools
. ~/.access-tools/bin/activate
python3 -m pip install fido2==2.0.0
access_cli="$PWD/bin/access.mjs"
umask 077
mkdir -p ~/.handrail-credentials
cd ~/.handrail-credentials
read -rs -p 'Production ACCESS_BOOTSTRAP> ' ACCESS_BOOTSTRAP
export ACCESS_BOOTSTRAP
node "$access_cli" provision clinton/warden
unset ACCESS_BOOTSTRAP
```

Retrieve ACCESS_BOOTSTRAP privately from the production secret store as the owner. Connect only the requested key each time. Use the cold-storage key for master and a separate key for daily. The helper cannot verify they are physically different tokens. Both sign the same enrollment within three minutes. If timing out, keep both credential files and retry. After a lost response, use audit to check the outcome first. Protect and back up the public *.credential.json files separately, especially master. Nonresident credentials need the ID in those files. Never discard the master or its PIN.

```sh
# Point this at an existing private file. No value goes in argv.
ACCESS_ITEM_FILE=/private/path/to/item node "$access_cli" put clinton/warden first
node "$access_cli" read clinton/warden first | cmp /private/path/to/item -
node "$access_cli" audit clinton/warden
# Export a master-only offline kit to encrypted removable media.
node "$access_cli" kit clinton/warden /secure/media/kit.json
node "$access_cli" offline clinton/warden first /secure/media/kit.json | cmp /private/path/to/item -
# Deliver this one-use bearer secret privately to the intended backend.
grant=$(node "$access_cli" grant clinton/warden first warden)
ACCESS_GRANT="$grant" node "$access_cli" redeem clinton/warden first warden | cmp /private/path/to/item -
unset grant
```

Use short ASCII tenant/project, item and audience labels (letters, numbers, underscore, hyphen). Items are create-only, up to 48 KiB minus 28 bytes. Use a new item name for rotation. Grants last 60 seconds by default, at most 300. Audience and item are bound to the encrypted payload. Possession of the grant and matching labels is sufficient. Give grants only to the intended process. A lost redemption response requires a fresh approval.

Use spare or enroll followed by project and a fresh local credential name. Use replace followed by project, fresh name and old ID. Use revoke or offboard followed by project and ID from audit. Use recover followed by project and a fresh name to invalidate **every** non-master credential and outstanding grant in that project. Pass a local credential name after the item to read or put with a replacement. Every lifecycle change requires the master. No server override. Revocation stops future broker access. It cannot recall copied plaintext, keys or previously exported backups.

### v1 SDK consumers

```ts
import {Access} from '@handrail/access'
const access = new Access('clinton/warden')
const value = await access.redeem('first', 'warden', oneTimeSecret)
try { await useItem(value) } finally { value.fill(0) }
```

The Node Enrollment and Signer interfaces support local hardware adapters. See bin/access.mjs and bin/fido.py. Never forward PRF results to the broker. Access.onboard combines provision and put. They commit separately. If put fails, retry put only.

## Development

```sh
npm ci --include=dev
npm test
npm pack --dry-run
```

Tests run locally without PostgreSQL, S3 or physical keys. The broker repository
runs end-to-end tests against this checkout, including Chromium and the CLI.

## Opt-in strict owner protocol v3

Use dedicated imports. An app backend may use `StrictRelay` from
`@handrail/access/strict` for untrusted public records and encrypted boxes.
Never give it keys, plaintext, control of the trusted app or an execution route.
A consumer token only pays for relay access.

* On an independently installed workstation use `sealLocal` and
  `new InstalledFido(confirm, absolutePythonPath)` from `@handrail/access/workstation`.
  The private, operator-controlled Python environment needs `fido2==2.0.0`.
  Verify that environment, USB permissions, helper and application through the independent distribution channel.
  Connect one physical USB key at a time. `confirm` must display the entire supplied
  string in trusted native code, compare the intended action and return true only
  for explicit approval. Never use a web page, a remote callback or auto-consent.
  `enroll()`, `pair(local,id)`, `approve(local,id,ticket,preparedNext?)` and
  `open(local,id,sealed,nonce => target.freshness(nonce))` are local operations.
  Use a synchronous private transport for that callback.
* On the protected target only, use `StrictTarget` from `@handrail/access/target`.
  A local, durable SQLite file per resource is authoritative. Protect it and
  the target private key against access, replacement and snapshot restoration.
  `node:sqlite` is experimental on Node 22. Deny when state is missing.
  Use `provision`, `begin`, `consume`, `rotate`, `current`, `audit` and `close`.
  Apply committed changes to local pins via `advance` and durable compare-and-swap.
* Follow [the v3 contract](https://github.com/c0x65o/handrail-access/blob/main/OWNER3.md)
  before integrating. Initial physical confirmation covers one or two distinct USB
  devices, phone, signing and recovery keys, target, scope and independent
  update authority. No passcode, web, escrow, legacy or all-lost recovery.
  Keep the host's update verification and monotonic storage independent.
  Password handoff is unavailable. Never forward an opened value.

The public synthetic connector vector is `test/support/owner.json`. All fixture
scalars are reproducible and unsafe outside tests. Regenerate a fresh example
with `node test/support/owner.mjs` after building. Run the adapter tests with
the dedicated Python interpreter and `-I test/owner_usb.py`.

### Strict vault (SDK 2.1.0)

On an independent device import `setup`, `edit`, `rekey`, and `OwnerVault` from
`@handrail/access/vault`. Use a separate StrictTarget and protected state file
per vault. Use opaque random item IDs. The catalog, scope and public factors
are visible to storage. Keep secret labels inside encrypted values.

1. Call `setup(scope, [usbFactor, phoneFactor])` once. A second FIDO factor
   is optional. Compare the complete head fingerprint and every recipient
   on independent equipment. Each factor pairs with the same head.
2. Create `vault = new OwnerVault(target, relay)`. Call
   `await vault.provision(confirmedHash, draft, orderedPairProofs)`.
   Save the confirmed public records separately. Never reinitialize a lost target.
3. For USB, use an installed client with an explicit confirmation callback.
   The caller owns and clears input and returned plaintext buffers.

```js
const draft = edit(await vault.current(), "create", id, value);
const change = await vault.apply(draft, requester, usb, factorId);
const plaintext = await vault.open(id, usb, factorId);
```

Use `update` for a replacement value and `remove` with no value for logical
removal. For phone edits, forward the locally prepared draft to the independent
target. Call `vault.begin(draft,requester,sessionKey)`, obtain a phone approval
and separate session proof, then `vault.commit(ticket,approval,sessionProof,draft.head,proofs)`.
Only a committed target change advances the catalog. Replicate that signed
change to installed clients via `advance` with a protected compare-and-swap.
Do not trust a head selected by the relay.

For rotation, `await rekey(current, nextFactors, openEntry)` opens each value
on the surviving trusted device and creates independent fresh item keys. The
callback must return an owned temporary buffer. Supply pair proofs from added
factors in order. Retiring a device requires a complete replacement roster
with a phone and at least one hardware key. A canceled operation leaves
the current revision intact. The target retires removed identities at commit.
A lost device may have copied previous values. Rotate upstream credentials too.

The relay's request size applies separately to each encrypted item and to
the catalog. Stage failures can leave unreferenced ciphertext. Removal does
not erase previous ciphertext, backups, or values already disclosed.

### Managed dual.1 routing

On the application server, use `AccessClient.fromEnv().profiles` with the
Secure Access consumer configuration. Derive the five strings in
`{app, organization, tenant, account, actor}` from the authenticated owner
and authorized tenant. Call `status(identity)` to discover routing. Only an
explicit owner POST should call `invite(identity)`. The private invitation
expires after five minutes and issuing another invalidates the earlier one.
Do not put it in URLs, logs, analytics, or command-line arguments.

On the installed workstation use `workstationInvitation(pinnedUrl, ticket)`.
Call `inspect()`, confirm the customer and account locally, and call
`workstationScope(preview, localPublicKey, independentUpdatePublicKey)`.
Persist the scope, new local target key and fresh relay secret from `nonce()`
privately before `claim(preview.id, hash(scope), secret)`. The result is a
scoped StrictRelay. Reopen it with `profileRelay(pinnedUrl, secret)`. Claim
is exclusively for routing. Actual vault creation still requires the local
dual.1 pairing procedure and both hardware proofs. Preserve existing
checkpoints even if the directory reports that a profile is missing.

Use `publishProfileHeartbeat(url, secret, scope, report, sign)` with a
synchronous local target signature callback and only public status metadata.
A null report indicates a connected client awaiting pairing. Check linked
responses with `verifyProfileHeartbeat(identity, linked)` and validate the
application report schema. A missing, malformed, or expired report cannot
establish current enrollment. The broker controls routing and can suppress
or substitute directory entries. Status is for display only. Never derive
a trusted local pin, recovery authority or execution permission from it.
