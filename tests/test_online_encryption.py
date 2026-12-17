import unittest
import base64
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app import create_app
from app import online_transfer
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


def create_signed_envelope(private_key):
    unsigned_envelope = b"SNENC002" + b"i" * 12 + b"c" * 20
    signature_der = private_key.sign(unsigned_envelope, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature_der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return unsigned_envelope + signature


class FakeRedis:
    def __init__(self):
        self.files = []

    def hgetall(self, _key):
        return {
            b"closed": b"0",
            b"owner_id": b"1",
            b"signer_public_key": self.signer_public_key.encode()
        }

    def smembers(self, _key):
        return {b"test-user"}

    def rpush(self, _key, file_id):
        self.files.append(file_id.encode())

    def lrange(self, _key, _start, _end):
        return self.files


class OnlineEncryptionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.fake_redis = FakeRedis()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["UPLOAD_FOLDER"] = self.temp_dir.name

        login_manager = self.app.login_manager
        login_manager.user_loader(
            lambda user_id: SimpleNamespace(
                id=int(user_id),
                username="test-user",
                is_authenticated=True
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
        self.fake_redis.signer_public_key = self.signer_public_key

    def tearDown(self):
        self.temp_dir.cleanup()

    def post_upload(self, file_id, content, filename="encrypted.bin"):
        with patch.object(online_transfer, "get_redis", return_value=self.fake_redis), \
                patch.object(online_transfer.socketio, "emit"):
            return self.client.post(
                "/online/upload/test-token",
                data={
                    "file_id": file_id,
                    "signer_public_key": self.signer_public_key,
                    "file": (BytesIO(content), filename)
                },
                content_type="multipart/form-data"
            )

    def test_online_upload_stores_ciphertext_under_opaque_id(self):
        file_id = "d" * 32
        encrypted_envelope = create_signed_envelope(self.signing_private_key)
        response = self.post_upload(file_id, encrypted_envelope, "private-name.txt")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["file_id"], file_id)
        stored_path = Path(self.temp_dir.name) / "test-token" / file_id
        self.assertEqual(stored_path.read_bytes(), encrypted_envelope)
        self.assertEqual(self.fake_redis.files, [file_id.encode()])

    def test_online_upload_rejects_plaintext(self):
        file_id = "e" * 32
        response = self.post_upload(file_id, b"plaintext", "private-name.txt")

        self.assertEqual(response.status_code, 400)
        self.assertFalse((Path(self.temp_dir.name) / "test-token" / file_id).exists())
        self.assertEqual(self.fake_redis.files, [])

    def test_online_upload_rejects_non_owner(self):
        other_client = self.app.test_client()
        with other_client.session_transaction() as session:
            session["_user_id"] = "2"
            session["_fresh"] = True
        with patch.object(online_transfer, "get_redis", return_value=self.fake_redis):
            response = other_client.post(
                "/online/upload/test-token",
                data={
                    "file_id": "f" * 32,
                    "signer_public_key": self.signer_public_key,
                    "file": (BytesIO(create_signed_envelope(self.signing_private_key)), "encrypted.bin")
                },
                content_type="multipart/form-data"
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.fake_redis.files, [])


if __name__ == "__main__":
    unittest.main()
