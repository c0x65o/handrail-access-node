"""Independent interop check for public synthetic fixture only (jwcrypto)."""
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jwcrypto import jwe, jwk
from jwcrypto.common import base64url_decode, base64url_encode


class OfflineVector(unittest.TestCase):
    def test_compact_jwe(self):
        data = json.loads((Path(__file__).parent / "support/offline.json").read_text())
        r = data["recipient"]
        scope = data["manifest"]["scope"]
        salt = hashlib.scrypt(b"fixture-only-password", salt=base64url_decode(r["salt"]),
                              n=32768, r=8, p=3, dklen=32, maxmem=67108864)
        info = json.dumps(["access.owner.3", "offline.key", [scope, r["id"], r["salt"]]],
                          sort_keys=True, separators=(",", ":")).encode()
        secret = hashlib.sha256(b"test-only/left/offline").digest()
        d = HKDF(hashes.SHA256(), 32, salt, info).derive(secret)
        point = base64url_decode(r["key"])
        key = jwk.JWK(kty="EC", crv="P-256", x=base64url_encode(point[1:33]),
                      y=base64url_encode(point[33:]), d=base64url_encode(d))
        message = jwe.JWE(algs=["ECDH-ES", "A256GCM"])
        message.deserialize(data["blocks"][0]["jwe"], key)
        self.assertEqual(message.payload, b"synthetic example")


if __name__ == "__main__":
    unittest.main()
