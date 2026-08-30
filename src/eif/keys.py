"""Signing keys.

EIF v1.0 defines one algorithm: ECDSA on NIST P-256 with SHA-256 ("ES256").
A single mandatory algorithm is a deliberate choice. Format-level algorithm
negotiation is a recurring source of downgrade attacks, and a verifier that
must support many curves is a verifier with more attack surface than the
thing it protects.

This module handles software keys, which is what a reference implementation
can offer. In a real capture pipeline the private key should live in hardware
— a TEE, a Secure Enclave, or a StrongBox-backed Android keystore — and this
class should be replaced by a thin wrapper over that hardware. Verification is
unchanged either way: the file carries a public key and a signature, and where
the private key lived is what L5 device attestation is for.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

from .errors import EIFCryptoError

_CURVE = ec.SECP256R1()


def key_id(public_key_der: bytes) -> str:
    """Stable identifier for a public key: SHA-256 of its DER SPKI encoding."""
    return hashlib.sha256(public_key_der).hexdigest()


class PublicKey:
    """A P-256 public key used to verify EIF seals and provenance entries."""

    __slots__ = ("_key",)

    def __init__(self, key: ec.EllipticCurvePublicKey) -> None:
        if not isinstance(key.curve, ec.SECP256R1):
            raise EIFCryptoError("EIF v1.0 requires a NIST P-256 key")
        self._key = key

    @classmethod
    def from_der(cls, der: bytes) -> PublicKey:
        try:
            loaded = serialization.load_der_public_key(der)
        except Exception as exc:
            raise EIFCryptoError(f"could not load public key: {exc}") from exc
        if not isinstance(loaded, ec.EllipticCurvePublicKey):
            raise EIFCryptoError("public key is not an elliptic-curve key")
        return cls(loaded)

    @classmethod
    def from_pem(cls, pem: bytes) -> PublicKey:
        try:
            loaded = serialization.load_pem_public_key(pem)
        except Exception as exc:
            raise EIFCryptoError(f"could not load public key: {exc}") from exc
        if not isinstance(loaded, ec.EllipticCurvePublicKey):
            raise EIFCryptoError("public key is not an elliptic-curve key")
        return cls(loaded)

    @classmethod
    def load(cls, path: str | Path) -> PublicKey:
        return cls.from_pem(Path(path).read_bytes())

    def to_der(self) -> bytes:
        return self._key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def to_pem(self) -> bytes:
        return self._key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def save(self, path: str | Path) -> None:
        Path(path).write_bytes(self.to_pem())

    @property
    def key_id(self) -> str:
        return key_id(self.to_der())

    def verify(self, signature: bytes, message: bytes) -> bool:
        """Verify a raw (r||s) 64-byte signature over ``message``.

        EIF stores signatures in the fixed-width IEEE P1363 form rather than
        DER. DER-encoded ECDSA signatures have several valid encodings for the
        same value, which has historically enabled signature-malleability and
        parser-differential bugs. Fixed-width has exactly one encoding.
        """
        if len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        try:
            self._key.verify(
                asym_utils.encode_dss_signature(r, s),
                message,
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        except InvalidSignature:
            return False
        except Exception:  # noqa: BLE001 - see below
            # Deliberately broad. This function is handed attacker-controlled
            # bytes and must answer the question "does this signature verify?"
            # with True or False, never by raising. A malformed point, a
            # backend error, or anything else unexpected all mean the same
            # thing to a caller: not verified.
            return False


class KeyPair:
    """A P-256 signing key together with its public half."""

    __slots__ = ("_private",)

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise EIFCryptoError("EIF v1.0 requires a NIST P-256 key")
        self._private = private_key

    @classmethod
    def generate(cls) -> KeyPair:
        return cls(ec.generate_private_key(_CURVE))

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> KeyPair:
        try:
            loaded = serialization.load_pem_private_key(pem, password=password)
        except Exception as exc:
            raise EIFCryptoError(f"could not load private key: {exc}") from exc
        if not isinstance(loaded, ec.EllipticCurvePrivateKey):
            raise EIFCryptoError("private key is not an elliptic-curve key")
        return cls(loaded)

    @classmethod
    def load(cls, path: str | Path, password: bytes | None = None) -> KeyPair:
        return cls.from_pem(Path(path).read_bytes(), password=password)

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self._private.public_key())

    @property
    def key_id(self) -> str:
        return self.public_key.key_id

    def to_pem(self, password: bytes | None = None) -> bytes:
        encryption: serialization.KeySerializationEncryption
        if password:
            encryption = serialization.BestAvailableEncryption(password)
        else:
            encryption = serialization.NoEncryption()
        return self._private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )

    def save(self, path: str | Path, password: bytes | None = None) -> None:
        target = Path(path)
        target.write_bytes(self.to_pem(password=password))
        try:
            target.chmod(0o600)
        except (OSError, NotImplementedError):
            # Windows and some filesystems do not support POSIX modes.
            pass

    def sign(self, message: bytes) -> bytes:
        """Sign ``message``, returning a 64-byte fixed-width (r||s) signature."""
        der = self._private.sign(message, ec.ECDSA(hashes.SHA256()))
        r, s = asym_utils.decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
