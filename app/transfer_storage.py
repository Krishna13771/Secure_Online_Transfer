import base64
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


ENCRYPTED_FILE_MAGIC = b"SNENC002"
MIN_ENCRYPTED_FILE_SIZE = len(ENCRYPTED_FILE_MAGIC) + 12 + 16 + 4 + 64
FILE_ID_PATTERN = re.compile(r"[a-f0-9]{32}\Z")
SIGNING_PUBLIC_KEY_PATTERN = re.compile(r"[A-Za-z0-9_-]{122}\Z")


def is_valid_file_id(file_id):
    return bool(FILE_ID_PATTERN.fullmatch(file_id or ""))


def is_valid_signing_public_key(encoded_key):
    if not SIGNING_PUBLIC_KEY_PATTERN.fullmatch(encoded_key or ""):
        return False
    encoded = encoded_key.replace("-", "+").replace("_", "/")
    try:
        key_der = base64.b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    except ValueError:
        return False
    return (
        len(key_der) == 91
        and key_der.startswith(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004"))
    )


def is_encrypted_upload(file_storage):
    stream = file_storage.stream
    stream.seek(0)
    prefix = stream.read(len(ENCRYPTED_FILE_MAGIC))
    stream.seek(0, 2)
    size = stream.tell()
    stream.seek(0)
    return prefix == ENCRYPTED_FILE_MAGIC and size >= MIN_ENCRYPTED_FILE_SIZE


def has_encrypted_envelope(path):
    with open(path, "rb") as encrypted_file:
        prefix = encrypted_file.read(len(ENCRYPTED_FILE_MAGIC))
        encrypted_file.seek(0, 2)
        size = encrypted_file.tell()
    return prefix == ENCRYPTED_FILE_MAGIC and size >= MIN_ENCRYPTED_FILE_SIZE


def has_valid_signature(stream, encoded_key):
    try:
        key_der = base64.urlsafe_b64decode(
            encoded_key + "=" * ((4 - len(encoded_key) % 4) % 4)
        )
        public_key = serialization.load_der_public_key(key_der)
    except (TypeError, ValueError):
        stream.seek(0)
        return False
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        stream.seek(0)
        return False

    stream.seek(0, 2)
    size = stream.tell()
    signed_size = size - 64
    if size < MIN_ENCRYPTED_FILE_SIZE:
        stream.seek(0)
        return False

    stream.seek(signed_size)
    raw_signature = stream.read(64)
    if len(raw_signature) != 64:
        stream.seek(0)
        return False
    stream.seek(0)
    if stream.read(len(ENCRYPTED_FILE_MAGIC)) != ENCRYPTED_FILE_MAGIC:
        stream.seek(0)
        return False

    digest = hashlib.sha256()
    remaining = signed_size
    stream.seek(0)
    while remaining:
        chunk = stream.read(min(1024 * 1024, remaining))
        if not chunk:
            stream.seek(0)
            return False
        digest.update(chunk)
        remaining -= len(chunk)
    stream.seek(0)

    signature_der = utils.encode_dss_signature(
        int.from_bytes(raw_signature[:32], "big"),
        int.from_bytes(raw_signature[32:], "big")
    )
    try:
        public_key.verify(
            signature_der,
            digest.digest(),
            ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def has_valid_file_signature(path, encoded_key):
    with open(path, "rb") as encrypted_file:
        return has_valid_signature(encrypted_file, encoded_key)
