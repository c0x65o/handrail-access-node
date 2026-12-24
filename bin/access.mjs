#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";
import {
  Access,
  host,
  decode,
  wrapContext,
  seal,
  open,
  token,
  mobileEnrollment,
  check,
  origin,
} from "../dist/index.js";
import {
  registerMaster,
  recoverVault,
  openKit,
  spkiFromCose,
} from "../dist/v2/cold.js";
const [cmd, project, item, arg] = process.argv.slice(2);
const sdk = new Access(project);
const tty = createInterface({ input: process.stdin, output: process.stderr });
async function usb(name, params) {
  await tty.question("Connect only " + name + " and press Enter> ");
  const p = spawnSync(
    "python3",
    [fileURLToPath(new URL("fido.py", import.meta.url))],
    {
      input: JSON.stringify({ host, name, ...params }),
      stdio: ["pipe", "pipe", "inherit"],
      env: { PATH: process.env.PATH, HOME: process.env.HOME },
    },
  );
  if (p.status !== 0) throw Error("USB operation failed");
  return JSON.parse(p.stdout);
}
async function key(name, create = false) {
  const file = name + ".credential.json";
  if (!existsSync(file) && create)
    writeFileSync(file, JSON.stringify(await usb(name, {})), {
      flag: "wx",
      mode: 0o600,
    });
  const { id, publicKey } = JSON.parse(readFileSync(file));
  return {
    id,
    async sign(message) {
      const r = await usb(name, { id, message });
      return { proof: r.proof, key: decode(r.key) };
    },
    async wrap(scope, root) {
      const { key } = await this.sign(token());
      try {
        return {
          id,
          publicKey,
          kind: "fido",
          wrap: seal(key, wrapContext(scope, id), root),
        };
      } finally {
        key.fill(0);
      }
    },
  };
}
// v2 cold-storage operations. The same physical master can serve v1 and v2.
const v2Url = process.env.HANDRAIL_ACCESS_URL || origin;
async function cold(id, message) {
  const r = await usb("master", { id, message, prf: "v2" });
  return { proof: v2Proof(r.proof), prf: new Uint8Array(decode(r.key)) };
}
const v2Proof = ({ signature, authenticatorData, clientDataJSON }) => ({
  signature,
  authenticatorData,
  clientDataJSON,
});
try {
  switch (cmd) {
    case "master-register": {
      check(process.env.ACCESS_BOOTSTRAP);
      await key("master", true);
      const { id, publicKey } = JSON.parse(
        readFileSync("master.credential.json"),
      );
      const record = await registerMaster(
        v2Url,
        process.env.ACCESS_BOOTSTRAP,
        {
          credentialId: id,
          publicKey: spkiFromCose(publicKey),
          label: "Global cold-storage master",
        },
        cold,
      );
      console.log("Registered master " + record.id);
      writeFileSync("master.escrow.json", JSON.stringify(record), {
        flag: "wx",
        mode: 0o600,
      });
      break;
    }
    case "vault-recover": {
      const ticket =
        process.env.ACCESS_TICKET ||
        (await tty.question("Recovery ticket> ")).trim();
      const { receipt, head } = await recoverVault(
        v2Url,
        ticket,
        cold,
        async (list) => {
          const typed = (
            await tty.question(
              "Type the pairing code shown on the new device> ",
            )
          )
            .trim()
            .toUpperCase();
          return list.find((x) => x.code === typed)?.device.id;
        },
      );
      console.log({ receipt, head });
      break;
    }
    case "vault-offline":
      process.stdout.write(
        await openKit(JSON.parse(readFileSync(project)), item, cold, arg),
      );
      break;
    case "provision":
      console.log(
        await sdk.provision(
          await key("master", true),
          await key("daily", true),
          process.env.ACCESS_BOOTSTRAP,
        ),
      );
      break;
    case "put":
      console.log(
        await sdk.put(
          await key(arg || "daily"),
          item,
          readFileSync(process.env.ACCESS_ITEM_FILE),
        ),
      );
      break;
    case "read":
      process.stdout.write(await sdk.unseal(await key(arg || "daily"), item));
      break;
    case "grant":
      console.log(await sdk.grant(await key("daily"), item, arg));
      break;
    case "redeem":
      process.stdout.write(
        await sdk.redeem(item, arg, process.env.ACCESS_GRANT),
      );
      break;
    case "audit":
      console.log(JSON.stringify(await sdk.audit(await key(item || "daily"))));
      break;
    case "spare":
    case "enroll":
    case "replace":
    case "recover":
      console.log(
        await sdk.lifecycle(
          await key("master"),
          cmd,
          await key(item, true),
          arg,
        ),
      );
      break;
    case "revoke":
    case "offboard":
      console.log(await sdk.revoke(await key("master"), item, cmd));
      break;
    case "kit": {
      const { output } = await sdk.approve(await key("master"), {
        op: "export",
      });
      writeFileSync(item, JSON.stringify(output), { flag: "wx", mode: 0o600 });
      break;
    }
    case "phone":
    case "phone-recover":
    case "phone-replace":
    case "phone-provision": {
      const { publicKey, agreement } = JSON.parse(readFileSync(item));
      const phone = mobileEnrollment(publicKey, agreement, async (msg) =>
        (
          await tty.question(
            "Approve on phone " + msg + " and paste signature> ",
          )
        ).trim(),
      );
      check(
        (
          await tty.question("Type the device ID shown on the trusted phone> ")
        ).trim() === phone.id,
      );
      const master = await key("master", cmd === "phone-provision");
      if (cmd === "phone-provision")
        console.log(
          await sdk.provision(master, phone, process.env.ACCESS_BOOTSTRAP),
        );
      else
        console.log(
          await sdk.lifecycle(
            master,
            cmd === "phone"
              ? "enroll"
              : cmd === "phone-replace"
                ? "replace"
                : "recover",
            phone,
            arg,
          ),
        );
      break;
    }
    case "offline": {
      const kit = JSON.parse(readFileSync(arg)),
        master = await key("master");
      check(kit.project === project && kit.master.id === master.id);
      const { key: k } = await master.sign(token());
      const root = open(k, wrapContext(project, master.id), kit.master.wrap);
      process.stdout.write(
        open(
          root,
          project + "/item/" + item,
          kit.items.find((i) => i.item === item).box,
        ),
      );
      break;
    }
    default:
      throw Error("See README for commands");
  }
} finally {
  tty.close();
}
