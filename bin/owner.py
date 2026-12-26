"""Installed USB adapter for Access owner v3. Private pipes only."""
import hashlib
import json
import os
import sys
import getpass

from fido2.hid import CtapHidDevice
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.utils import websafe_encode as enc

RP = "owner.access.invalid"


class Interaction(UserInteraction):
    def __init__(self, request):
        self.gui = "pin" in request
        self.pin = request.get("pin")

    def prompt_up(self):
        if self.gui:
            return
        print("Touch the paired USB key", file=sys.stderr)

    def request_pin(self, permissions, rp_id):
        if self.gui:
            pin, self.pin = self.pin, None
            if not isinstance(pin, str) or not pin:
                raise RuntimeError("Local PIN required")
            return pin
        return getpass.getpass("USB key PIN> ")


def run(req):
    devices = list(CtapHidDevice.list_devices())
    if len(devices) != 1:
        raise RuntimeError("Connect exactly one USB authenticator")
    client = Fido2Client(devices[0], DefaultClientDataCollector("https://" + RP), Interaction(req))
    if req["action"] == "create":
        reg = client.make_credential({
            "rp": {"id": RP, "name": "Access owner v3"},
            "user": {"id": enc(os.urandom(32)), "name": "owner", "displayName": "Owner"},
            "challenge": enc(os.urandom(32)),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"userVerification": "required", "residentKey": "discouraged"},
            "extensions": {"prf": {}},
        })
        auth = reg.response.attestation_object.auth_data
        data = auth.credential_data
        key = data.public_key
        if (auth.flags & 0x1f != 5 or key[3] != -7 or key[-1] != 1
                or not reg.client_extension_results.prf.enabled):
            raise RuntimeError("Single-device ES256 with UV and PRF required")
        return {"id": enc(data.credential_id), "sign": enc(b"\x04" + key[-2] + key[-3])}
    options = {
        "rpId": RP, "challenge": req["challenge"], "userVerification": "required",
        "allowCredentials": [{"type": "public-key", "id": req["id"]}],
    }
    if req["action"] in ("derive", "offline"):
        purpose = b"access.offline.1" if req["action"] == "offline" else b"access.owner.3.wrap"
        salt = hashlib.sha256(purpose).digest()
        options["extensions"] = {"prf": {"eval": {"first": enc(salt)}}}
    elif req["action"] != "assert":
        raise ValueError("Invalid operation")
    result = client.get_assertion(options).get_response(0)
    if enc(result.raw_id) != req["id"]:
        raise ValueError("Wrong USB key")
    a = result.response
    out = {"kind": "fido", "id": req["id"], "client": enc(a.client_data),
           "auth": enc(a.authenticator_data), "signature": enc(a.signature)}
    if req["action"] in ("derive", "offline"):
        out["secret"] = enc(result.client_extension_results.prf.results.first)
    return out


if __name__ == "__main__":
    print(json.dumps(run(json.load(sys.stdin))))
