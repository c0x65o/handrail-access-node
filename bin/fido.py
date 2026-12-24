"""Local USB helper. Only talk to a trusted parent over private pipes."""
import sys, os, json, getpass, hashlib
from fido2 import cbor
from fido2.hid import CtapHidDevice
from fido2.client import Fido2Client, DefaultClientDataCollector, UserInteraction
from fido2.utils import websafe_encode as enc

class Interaction(UserInteraction):
    def prompt_up(self):
        print("Touch the security key", file=sys.stderr)

    def request_pin(self, permissions, rp_id):
        return getpass.getpass("Security key PIN> ")

    def request_uv(self, permissions, rp_id):
        return True

def main():
    req = json.load(sys.stdin)
    rp = req["host"]
    if rp != "handrail-access-access.handrail.prod.handrail-daas.com":
        raise ValueError("unexpected relying party")
    devices = list(CtapHidDevice.list_devices())
    if len(devices) != 1:
        raise RuntimeError("Connect only the requested USB key")
    client = Fido2Client(devices[0], DefaultClientDataCollector("https://" + rp), Interaction())
    if "id" not in req:
        registration = client.make_credential({
            "rp": {"id": rp, "name": "Handrail Access"},
            "user": {"id": enc(os.urandom(32)), "name": req["name"], "displayName": req["name"]},
            "challenge": enc(os.urandom(32)),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"userVerification": "required","residentKey": "discouraged"},
            "extensions": {"prf": {}},
        })
        data = registration.response.attestation_object.auth_data.credential_data
        if not dict(registration)["clientExtensionResults"].get("prf", {}).get("enabled"):
            raise RuntimeError("Security key must support PRF / hmac-secret")
        return {"id": enc(data.credential_id), "publicKey": enc(cbor.encode(data.public_key))}
    salt = {"v1": b"access/v1/wrap", "v2": b"access/v2/prf"}[req.get("prf", "v1")]
    result = dict(client.get_assertion({
        "rpId": rp, "challenge": req["message"], "userVerification": "required",
        "allowCredentials": [{"type": "public-key", "id": req["id"]}],
        "extensions": {"prf": {"eval": {"first": enc(hashlib.sha256(salt).digest())}}},
    }).get_response(0))
    if result["id"] != req["id"]:
        raise RuntimeError("Credential mismatch")
    return {"proof": result["response"], "key": result["clientExtensionResults"]["prf"]["results"]["first"]}

if __name__ == "__main__":
    print(json.dumps(main()))
