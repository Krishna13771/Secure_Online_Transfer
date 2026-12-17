import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import base64

from app import create_app
from app import lan_transfer
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


def create_signed_envelope(private_key):
    unsigned_envelope = b"SNENC002" + b"i" * 12 + b"c" * 20
    signature_der = private_key.sign(unsigned_envelope, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature_der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return unsigned_envelope + signature


class LanEncryptionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.folder = Path(self.temp_dir.name) / "session_test"
        self.folder.mkdir()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["UPLOAD_FOLDER"] = self.temp_dir.name
        self.app.login_manager.user_loader(
            lambda user_id: SimpleNamespace(
                id=int(user_id),
                username="test-user",
                is_authenticated=True,
                get_id=lambda: user_id
            )
        )
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["_user_id"] = "1"
            session["_fresh"] = True
        self.signing_private_key = ec.generate_private_key(ec.SECP256R1())
        signing_der = self.signing_private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.signer_public_key = base64.urlsafe_b64encode(signing_der).decode().rstrip("=")
        lan_transfer.BASE_UPLOAD_DIR = None
        lan_transfer.ACTIVE_SESSIONS.clear()
        lan_transfer.ACTIVE_SESSIONS.update({
            "folder": str(self.folder),
            "otp": 123456,
            "username": "test",
            "password": "secret",
            "owner": "1",
            "signer_public_key": self.signer_public_key
        })

    def tearDown(self):
        lan_transfer.ACTIVE_SESSIONS.clear()
        lan_transfer.BASE_UPLOAD_DIR = None
        self.temp_dir.cleanup()

    def test_encrypted_upload_is_stored_under_opaque_id(self):
        file_id = "a" * 32
        encrypted_envelope = create_signed_envelope(self.signing_private_key)
        response = self.client.post(
            "/lan/upload",
            data={
                "file_id": file_id,
                "signer_public_key": self.signer_public_key,
                "file": (BytesIO(encrypted_envelope), "encrypted.bin")
            },
            content_type="multipart/form-data"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["file_id"], file_id)
        self.assertEqual([path.name for path in self.folder.iterdir()], [file_id])
        self.assertEqual((self.folder / file_id).read_bytes(), encrypted_envelope)

    def test_plaintext_upload_is_rejected(self):
        response = self.client.post(
            "/lan/upload",
            data={
                "file_id": "b" * 32,
                "signer_public_key": self.signer_public_key,
                "file": (BytesIO(b"plaintext"), "private-name.txt")
            },
            content_type="multipart/form-data"
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse((self.folder / ("b" * 32)).exists())

    def test_plaintext_legacy_file_is_not_downloaded(self):
        file_id = "c" * 32
        (self.folder / file_id).write_bytes(b"plaintext")
        lan_transfer.ACTIVE_SESSIONS["folder"] = str(self.folder)

        response = self.client.get("/lan/download/" + file_id)

        self.assertEqual(response.status_code, 404)

    def test_only_the_session_creator_can_upload(self):
        other_client = self.app.test_client()
        with other_client.session_transaction() as session:
            session["_user_id"] = "2"
            session["_fresh"] = True

        response = other_client.post(
            "/lan/upload",
            data={
                "file_id": "f" * 32,
                "signer_public_key": self.signer_public_key,
                "file": (BytesIO(create_signed_envelope(self.signing_private_key)), "encrypted.bin")
            },
            content_type="multipart/form-data"
        )

        self.assertEqual(response.status_code, 403)
        self.assertFalse((self.folder / ("f" * 32)).exists())


if __name__ == "__main__":
    unittest.main()
