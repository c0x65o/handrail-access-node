"""Exercise the installed adapter without opening HID or requesting a PIN."""
import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fido2.utils import websafe_encode as enc
from fido2.webauthn import CollectedClientData, PublicKeyCredentialRequestOptions

spec = importlib.util.spec_from_file_location("adapter", Path(__file__).parents[1] / "bin/owner.py")
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class UsbTest(unittest.TestCase):
    def test_missing_or_multiple_keys(self):
        for devices in ([], [object(), object()]):
            with patch.object(adapter.CtapHidDevice, "list_devices", return_value=devices):
                with self.assertRaises(RuntimeError):
                    adapter.run({"action": "create"})

    def test_gui_pin_never_falls_back_to_console(self):
        gui = adapter.Interaction({"pin": "fixture"})
        self.assertEqual(gui.request_pin(None, None), "fixture")
        with self.assertRaises(RuntimeError):
            gui.request_pin(None, None)
        with self.assertRaises(RuntimeError):
            adapter.Interaction({"pin": None}).request_pin(None, None)

    def test_approval_does_not_request_prf(self):
        credential = bytes(32)
        challenge = enc(bytes(range(32)))
        client = CollectedClientData.create("webauthn.get", challenge, "https://" + adapter.RP)
        response = SimpleNamespace(raw_id=credential, response=SimpleNamespace(
            client_data=client, authenticator_data=bytes(37), signature=b"fixture"))
        with patch.object(adapter.CtapHidDevice, "list_devices", return_value=[object()]), \
                patch.object(adapter, "Fido2Client") as factory:
            get = factory.return_value.get_assertion
            get.return_value.get_response.return_value = response
            result = adapter.run({"action": "assert", "id": enc(credential), "challenge": challenge})
            options = PublicKeyCredentialRequestOptions.from_dict(get.call_args.args[0])
            self.assertEqual(options.user_verification, "required")
            self.assertEqual(options.rp_id, "owner.access.invalid")
            self.assertEqual(options.allow_credentials[0].id, credential)
            self.assertIsNone(options.extensions)
            self.assertNotIn("secret", result)
            response.client_extension_results = SimpleNamespace(
                prf=SimpleNamespace(results=SimpleNamespace(first=bytes(32))))
            for action, purpose in [("derive", b"access.owner.3.wrap"), ("offline", b"access.offline.1")]:
                result = adapter.run({"action": action, "id": enc(credential), "challenge": challenge})
                options = get.call_args.args[0]
                self.assertEqual(options["extensions"]["prf"]["eval"]["first"],
                                 enc(adapter.hashlib.sha256(purpose).digest()))
                self.assertEqual(result["secret"], enc(bytes(32)))
            with self.assertRaises(ValueError):
                adapter.run({"action": "assert", "id": enc(b"other"), "challenge": challenge})


if __name__ == "__main__":
    unittest.main()
