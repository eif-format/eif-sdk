"""The EIF file object: capture, load, save.

The seal is a signature over three commitments — the Capture Attestation
Block, the Structural Integrity Layer root, and the image data — bound
together under a domain-separated prefix. Signing the three separately would
allow a valid CAB from one file to be paired with the image from another;
signing their concatenation binds them into one statement.

    seal_input = "EIF-SEAL-v1\\0"
               || SHA-256(canonical CAB)
               || SIL merkle root
               || SHA-256(image data)
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import container, imaging
from .cab import CaptureAttestation
from .canonical import canonicalise, parse
from .constants import (
    CHUNK_CAB,
    CHUNK_IEND,
    CHUNK_IMGD,
    CHUNK_PVCH,
    CHUNK_SEAL,
    CHUNK_SIL,
    DEFAULT_TILE_SIZE,
    SEAL_DOMAIN,
    SIGNATURE_ALGORITHM,
)
from .errors import EIFFormatError
from .keys import KeyPair, PublicKey
from .merkle import MerkleTree, hash_leaf
from .provenance import ProvenanceChain


def seal_input(cab_digest: bytes, merkle_root: bytes, image_digest: bytes) -> bytes:
    return SEAL_DOMAIN + cab_digest + merkle_root + image_digest


@dataclass
class Seal:
    """The cryptographic seal binding CAB, SIL and image data."""

    algorithm: str
    public_key_der: bytes
    signature: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "public_key": self.public_key_der.hex(),
            "signature": self.signature.hex(),
        }

    def encode(self) -> bytes:
        return canonicalise(self.to_dict())

    @classmethod
    def decode(cls, payload: bytes) -> "Seal":
        data = parse(payload)
        try:
            return cls(
                algorithm=str(data["algorithm"]),
                public_key_der=bytes.fromhex(data["public_key"]),
                signature=bytes.fromhex(data["signature"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EIFFormatError(f"malformed seal: {exc}") from exc

    def digest(self) -> str:
        """Hash of the seal, used as the provenance chain's genesis link."""
        return hashlib.sha256(self.encode()).hexdigest()


@dataclass
class StructuralIntegrityLayer:
    """The tile grid and its Merkle tree."""

    tile_size: int
    columns: int
    rows: int
    leaves: tuple[bytes, ...]

    @property
    def tree(self) -> MerkleTree:
        return MerkleTree(list(self.leaves))

    @property
    def root(self) -> bytes:
        return self.tree.root

    def to_dict(self) -> dict[str, Any]:
        return {
            "columns": self.columns,
            "leaves": [leaf.hex() for leaf in self.leaves],
            "merkle_root": self.root.hex(),
            "rows": self.rows,
            "tile_size": self.tile_size,
        }

    def encode(self) -> bytes:
        return canonicalise(self.to_dict())

    @classmethod
    def decode(cls, payload: bytes) -> "StructuralIntegrityLayer":
        data = parse(payload)
        try:
            leaves = tuple(bytes.fromhex(leaf) for leaf in data["leaves"])
            sil = cls(
                tile_size=int(data["tile_size"]),
                columns=int(data["columns"]),
                rows=int(data["rows"]),
                leaves=leaves,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EIFFormatError(f"malformed structural integrity layer: {exc}") from exc
        if sil.root.hex() != data.get("merkle_root"):
            raise EIFFormatError(
                "structural integrity layer root does not match its own leaves"
            )
        return sil

    @classmethod
    def build(cls, image: imaging.DecodedImage, tile_size: int) -> "StructuralIntegrityLayer":
        tile_bytes = imaging.tiles(image, tile_size)
        columns, rows = imaging.grid_dimensions(image.width, image.height, tile_size)
        leaves = tuple(hash_leaf(i, tile) for i, tile in enumerate(tile_bytes))
        return cls(tile_size=tile_size, columns=columns, rows=rows, leaves=leaves)


class EIFFile:
    """An EIF file in memory."""

    __slots__ = ("cab", "sil", "seal", "provenance", "image_data")

    def __init__(
        self,
        cab: CaptureAttestation,
        sil: StructuralIntegrityLayer,
        seal: Seal,
        provenance: ProvenanceChain,
        image_data: bytes,
    ) -> None:
        self.cab = cab
        self.sil = sil
        self.seal = seal
        self.provenance = provenance
        self.image_data = image_data

    # -- construction ---------------------------------------------------------

    @classmethod
    def capture(
        cls,
        image_data: bytes,
        attestation: CaptureAttestation,
        keypair: KeyPair,
        tile_size: int = DEFAULT_TILE_SIZE,
    ) -> "EIFFile":
        """Seal image bytes into a new EIF file.

        ``image_data`` must already be in a permitted losslessly-decodable
        format; use :func:`eif.imaging.encode_png` to convert an existing file.
        """
        decoded = imaging.decode(image_data)
        sil = StructuralIntegrityLayer.build(decoded, tile_size)

        attestation.image_width = decoded.width
        attestation.image_height = decoded.height
        attestation.image_format = decoded.source_format
        attestation.tile_size = tile_size
        attestation.key_id = keypair.key_id

        image_digest = hashlib.sha256(image_data).digest()
        message = seal_input(attestation.digest(), sil.root, image_digest)
        seal = Seal(
            algorithm=SIGNATURE_ALGORITHM,
            public_key_der=keypair.public_key.to_der(),
            signature=keypair.sign(message),
        )
        chain = ProvenanceChain(genesis_hash=seal.digest())
        chain.append(action="capture", actor=attestation.device.app_id or "capture-device",
                     keypair=keypair)
        return cls(attestation, sil, seal, chain, image_data)

    # -- serialisation --------------------------------------------------------

    def to_bytes(self) -> bytes:
        return container.write(
            [
                container.Chunk(CHUNK_CAB, self.cab.encode()),
                container.Chunk(CHUNK_SIL, self.sil.encode()),
                container.Chunk(CHUNK_SEAL, self.seal.encode()),
                container.Chunk(CHUNK_PVCH, self.provenance.encode()),
                container.Chunk(CHUNK_IMGD, self.image_data),
                container.Chunk(CHUNK_IEND, b""),
            ]
        )

    def save(self, path: str | Path) -> None:
        Path(path).write_bytes(self.to_bytes())

    @classmethod
    def from_bytes(cls, data: bytes) -> "EIFFile":
        container.read_header(data)
        payloads: dict[bytes, bytes] = {}
        for chunk, crc_ok in container.iter_chunks(data):
            if not crc_ok:
                raise EIFFormatError(
                    f"CRC mismatch in chunk {chunk.type.decode('ascii', 'replace')}; "
                    "the file is corrupt"
                )
            if chunk.type != CHUNK_IEND:
                payloads[chunk.type] = chunk.payload
        missing = [
            t.decode() for t in (CHUNK_CAB, CHUNK_SIL, CHUNK_SEAL, CHUNK_PVCH, CHUNK_IMGD)
            if t not in payloads
        ]
        if missing:
            raise EIFFormatError(f"file is missing required chunks: {', '.join(missing)}")
        return cls(
            cab=CaptureAttestation.decode(payloads[CHUNK_CAB]),
            sil=StructuralIntegrityLayer.decode(payloads[CHUNK_SIL]),
            seal=Seal.decode(payloads[CHUNK_SEAL]),
            provenance=ProvenanceChain.decode(payloads[CHUNK_PVCH]),
            image_data=payloads[CHUNK_IMGD],
        )

    @classmethod
    def load(cls, path: str | Path) -> "EIFFile":
        return cls.from_bytes(Path(path).read_bytes())

    # -- accessors ------------------------------------------------------------

    @property
    def image_hash(self) -> str:
        return hashlib.sha256(self.image_data).hexdigest()

    @property
    def public_key(self) -> PublicKey:
        return PublicKey.from_der(self.seal.public_key_der)

    def export_image(self, path: str | Path) -> None:
        """Write the embedded image out as an ordinary image file."""
        Path(path).write_bytes(self.image_data)

    def verify(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Run the verification protocol. See :mod:`eif.verify`."""
        from .verify import verify as _verify

        return _verify(self, *args, **kwargs)
