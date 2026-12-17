"""Authenticate complete journal bytes within an image's export authority."""
from pathlib import Path

from contract import fields, require

KEY_PATH = Path("/opt/exposure-journal.key")
FORMAT = "exposure.stage-4.journal.v1"


class Signer:
    def __init__(self, seed):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.key = Ed25519PrivateKey.from_private_bytes(seed)
        self.public = self.key.public_key().public_bytes_raw().hex()

    @classmethod
    def local(cls):
        return cls(KEY_PATH.read_bytes()) if KEY_PATH.is_file() else None

    def proof(self, digest):
        return {"public_key": self.public, "signature": self.key.sign(FORMAT.encode("ascii") + b"\x00" + digest).hex()}


def verify_proof(proof, digest, archive_format):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    fields(proof, ("public_key", "signature"))
    for name, size in (("public_key", 64), ("signature", 128)):
        value = proof[name]
        require(type(value) is str and len(value) == size and bytes.fromhex(value).hex() == value)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(proof["public_key"])).verify(
            bytes.fromhex(proof["signature"]), archive_format.encode("ascii") + b"\x00" + digest)
    except InvalidSignature:
        require(False, "Invalid journal signature")
