"""EIF — Evidence Integrity Framework reference SDK.

EIF is an open file format that binds a photograph to cryptographic proof of
how it was captured. The proof is structural: it lives inside the container
alongside the pixels, covers a per-tile Merkle tree of the image, and cannot
be separated from the image without invalidating it.

Quick start::

    from eif import KeyPair, CaptureAttestation, Device, EIFFile, imaging

    keypair = KeyPair.generate()
    attestation = CaptureAttestation(
        device=Device(make="Acme", model="Field-1", app_id="com.example.claims"),
        challenge="server-issued-nonce",
    )
    png = imaging.encode_png("damage.jpg")
    eif = EIFFile.capture(png, attestation, keypair)
    eif.save("damage.eif")

    report = EIFFile.load("damage.eif").verify(
        expected_public_key=keypair.public_key
    )
    print(report["valid"])

Specification: https://github.com/eif-format/specification
"""

from .cab import CaptureAttestation, Device, Location
from .constants import (
    DEFAULT_TILE_SIZE,
    FORMAT_VERSION_MAJOR,
    FORMAT_VERSION_MINOR,
    PERMITTED_TILE_SIZES,
    SIGNATURE_ALGORITHM,
    VERIFICATION_LEVELS,
)
from .errors import (
    EIFCanonicalisationError,
    EIFCryptoError,
    EIFError,
    EIFFormatError,
    EIFImageError,
    EIFProvenanceError,
)
from .file import EIFFile, Seal, StructuralIntegrityLayer
from .keys import KeyPair, PublicKey
from .merkle import InclusionProof, MerkleTree
from .provenance import ProvenanceChain, ProvenanceEntry
from .verify import summarise, verify

__version__ = "0.1.0"
__spec_version__ = f"{FORMAT_VERSION_MAJOR}.{FORMAT_VERSION_MINOR}"

__all__ = [
    "DEFAULT_TILE_SIZE",
    "PERMITTED_TILE_SIZES",
    "SIGNATURE_ALGORITHM",
    "VERIFICATION_LEVELS",
    "CaptureAttestation",
    "Device",
    "EIFCanonicalisationError",
    "EIFCryptoError",
    "EIFError",
    "EIFFile",
    "EIFFormatError",
    "EIFImageError",
    "EIFProvenanceError",
    "InclusionProof",
    "KeyPair",
    "Location",
    "MerkleTree",
    "ProvenanceChain",
    "ProvenanceEntry",
    "PublicKey",
    "Seal",
    "StructuralIntegrityLayer",
    "__spec_version__",
    "__version__",
    "summarise",
    "verify",
]
