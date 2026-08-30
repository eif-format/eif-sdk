"""Constants defined by the EIF Format Specification v1.0.

Every value in this module is normative. Changing one produces files that
are not EIF files. See the specification repository:
https://github.com/eif-format/specification
"""

# --- Container ---------------------------------------------------------------

#: File magic. Eight bytes, chosen on the same principle as the PNG signature:
#: byte 0 has the high bit set so that transfer over a 7-bit channel is
#: detected; b"\r\n" then b"\x1a" then b"\n" detect CRLF translation, DOS
#: end-of-file truncation, and LF translation respectively.
MAGIC = b"\x89EIF\r\n\x1a\n"

FORMAT_VERSION_MAJOR = 1
FORMAT_VERSION_MINOR = 0

#: Fixed-size file header: MAGIC (8) + major (1) + minor (1) + reserved (2)
#: + chunk_count (4).
HEADER_SIZE = 16

#: Chunk framing: type (4) + length (4) + payload (length) + crc32 (4).
CHUNK_TYPE_SIZE = 4
CHUNK_LENGTH_SIZE = 4
CHUNK_CRC_SIZE = 4

# Chunk type codes.
CHUNK_CAB = b"CABK"  # Capture Attestation Block
CHUNK_SIL = b"SILT"  # Structural Integrity Layer
CHUNK_SEAL = b"SEAL"  # Cryptographic Seal
CHUNK_PVCH = b"PVCH"  # Provenance Chain
CHUNK_IMGD = b"IMGD"  # Image Data
CHUNK_IEND = b"IEND"  # End of file

#: Chunks that must be present in a conformant v1.0 file, in this order.
REQUIRED_CHUNKS = (CHUNK_CAB, CHUNK_SIL, CHUNK_SEAL, CHUNK_PVCH, CHUNK_IMGD, CHUNK_IEND)

#: Maximum size of any single chunk payload (256 MiB). Bounds memory use in
#: verifiers processing untrusted input.
MAX_CHUNK_PAYLOAD = 256 * 1024 * 1024

# --- Structural Integrity Layer ----------------------------------------------

#: Default tile edge in pixels. The specification permits 16, 32, 64 or 128.
DEFAULT_TILE_SIZE = 64
PERMITTED_TILE_SIZES = (16, 32, 64, 128)

#: Domain separation tags for the Merkle tree, following the construction in
#: RFC 6962 Section 2.1. Distinct prefixes for leaves and internal nodes
#: prevent the second-preimage attack that affects naive Merkle trees.
MERKLE_LEAF_PREFIX = b"\x00"
MERKLE_NODE_PREFIX = b"\x01"

# --- Cryptography ------------------------------------------------------------

#: The only signature algorithm defined in v1.0: ECDSA over NIST P-256 with
#: SHA-256, as specified in FIPS 186-4.
SIGNATURE_ALGORITHM = "ES256"

HASH_ALGORITHM = "SHA-256"

#: Domain separation string prefixed to the seal signing input. Prevents a
#: signature produced for one EIF purpose being replayed as another.
SEAL_DOMAIN = b"EIF-SEAL-v1\x00"

#: Domain separation string for provenance chain entry hashing.
PROVENANCE_DOMAIN = b"EIF-PVCH-v1\x00"

# --- Image data --------------------------------------------------------------

#: v1.0 stores image data in a losslessly decodable form so that tile hashes
#: recompute bit-identically on any conformant decoder. Lossy payload profiles
#: are deferred to a later version; see specification Section 5.4.
PERMITTED_IMAGE_FORMATS = ("PNG",)

# --- Verification ------------------------------------------------------------

VERIFICATION_LEVELS = (
    "L1_format",
    "L2_cryptographic",
    "L3_temporal",
    "L4_provenance",
    "L5_device",
)

#: Levels that a verifier can complete with no network access.
OFFLINE_LEVELS = ("L1_format", "L2_cryptographic", "L3_temporal", "L4_provenance")

#: Default tolerance, in seconds, for L3 temporal checks. A capture timestamp
#: further ahead of the verifier's clock than this is rejected.
DEFAULT_CLOCK_SKEW_TOLERANCE = 300
