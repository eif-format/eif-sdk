# API reference

Everything importable from `eif`. The format itself is defined in the [specification](https://github.com/eif-format/specification).

```python
from eif import (
    CaptureAttestation, Device, Location,
    EIFFile, Seal, StructuralIntegrityLayer,
    KeyPair, PublicKey,
    MerkleTree, InclusionProof,
    ProvenanceChain, ProvenanceEntry,
    verify, summarise, imaging,
)
```

---

## Keys

### `KeyPair`

| Member | Description |
|---|---|
| `KeyPair.generate()` | New P-256 key |
| `KeyPair.load(path, password=None)` | Load from a PEM file |
| `KeyPair.from_pem(pem, password=None)` | Load from PEM bytes |
| `.public_key` | The matching `PublicKey` |
| `.key_id` | SHA-256 of the DER public key, lowercase hex |
| `.to_pem(password=None)` | PKCS#8 PEM bytes |
| `.save(path, password=None)` | Write PEM, `0600` where supported |
| `.sign(message) -> bytes` | 64-byte fixed-width `r‖s` signature |

### `PublicKey`

| Member | Description |
|---|---|
| `PublicKey.load(path)` / `.from_pem(pem)` / `.from_der(der)` | Load |
| `.key_id` | Identifier |
| `.to_pem()` / `.to_der()` / `.save(path)` | Serialise |
| `.verify(signature, message) -> bool` | Returns `False` rather than raising on any failure, including malformed input |

Only P-256 is accepted; other curves raise `EIFCryptoError`.

---

## Attestation

### `CaptureAttestation`

| Field | Type | Notes |
|---|---|---|
| `capture_time` | `str` | RFC 3339 UTC. Defaults to now |
| `device` | `Device` | |
| `location` | `Location \| None` | |
| `challenge` | `str \| None` | Server nonce. See the [integration guide](integration-guide.md) |
| `session_id` | `str \| None` | |
| `annotations` | `dict` | Signed; no meaning defined by the format. Where a C2PA manifest goes |
| `image_width`, `image_height`, `image_format`, `tile_size`, `key_id` | | Set by `EIFFile.capture()`; do not set these yourself |

### `Device`

`make`, `model`, `os`, `app_id`, `app_version` — all `str`, all optional.

### `Location`

`latitude` and `longitude` are **strings** holding decimal degrees, `accuracy_m` an `int`, `source` one of `gps`, `network`, `fused`, `manual`.

Strings, not floats: floating-point values are prohibited in signed structures because shortest round-trip formatting differs across platforms, which would produce signatures that verify on one machine and fail on another.

---

## Files

### `EIFFile`

| Member | Description |
|---|---|
| `EIFFile.capture(image_data, attestation, keypair, tile_size=64)` | Seal image bytes. `image_data` must be PNG |
| `EIFFile.load(path)` / `.from_bytes(data)` | Read. Raises `EIFFormatError` on a malformed file |
| `.save(path)` / `.to_bytes()` | Write |
| `.verify(**kwargs)` | See below |
| `.cab`, `.sil`, `.seal`, `.provenance`, `.image_data` | The five blocks |
| `.image_hash` | SHA-256 of the stored image bytes, hex |
| `.public_key` | The key from the seal |
| `.export_image(path)` | Write the embedded image out |

### `StructuralIntegrityLayer`

`.tile_size`, `.columns`, `.rows`, `.leaves`, `.root`, `.tree`.

### `Seal`

`.algorithm`, `.public_key_der`, `.signature`, `.digest()` — the digest being the provenance chain's genesis link.

---

## Verification

```python
report = eif.verify(
    expected_public_key=None,      # pin the key — do this
    provenance_keys=None,          # {key_id: PublicKey} for chain signatures
    attestation_verifier=None,     # callable for L5
    localise_tampering=True,
    clock_skew_tolerance=300,
    now=None,
)
```

Never raises on an invalid file. Returns:

```python
{
  "spec_version": "1.0",
  "key_id": "...",
  "image_hash": "...",
  "L1_format":        {"valid": bool, "findings": [str]},
  "L2_cryptographic": {"valid": bool, "findings": [str],
                       "signature_valid": bool, "structure_intact": bool,
                       "altered_tiles": [{"index", "column", "row", "bounds"}],
                       "altered_tile_count": int, "total_tiles": int},
  "L3_temporal":      {"valid": bool, "findings": [str],
                       "capture_time": str, "age_seconds": int},
  "L4_provenance":    {"valid": bool, "findings": [dict],
                       "entry_count": int, "chain_head": str},
  "L5_device":        {"valid": bool | None, "evaluated": bool, ...},
  "key_pinning":      {"valid": bool, "detail": str},   # only if a key was pinned
  "offline_valid":    bool,   # L1-L4
  "valid":            bool,
}
```

`L5_device["valid"]` is `None` when no verifier was supplied. Treat `None` as "not evaluated", never as a pass.

`summarise(report) -> str` renders the report as human-readable text.

### The L5 verifier interface

```python
def verifier(key_id: str, cab: dict) -> dict:
    return {"valid": True, "security_level": "strongbox"}
```

An exception raised inside a verifier is caught and reported as an L5 failure; it does not abort the rest of the report.

---

## Provenance

### `ProvenanceChain`

| Member | Description |
|---|---|
| `.append(action, actor, detail=None, keypair=None, timestamp=None)` | Append; signs if a keypair is given |
| `.entries` | Tuple of `ProvenanceEntry` |
| `.genesis_hash`, `.head_hash()` | Chain endpoints |
| `.validate(public_keys=None)` | List of findings; empty means intact |

Finding issues: `sequence_mismatch`, `broken_link`, `hash_mismatch`, `invalid_signature`, `unverified_signature`.

`unverified_signature` means no key was supplied for that entry — it does not by itself fail L4, because a verifier that has never seen an actor's key cannot conclude the entry is forged.

---

## Merkle

### `MerkleTree`

| Member | Description |
|---|---|
| `MerkleTree(leaves)` / `.from_tiles(tiles)` | Construct |
| `.root`, `.leaves`, `.leaf_count` | |
| `.inclusion_proof(index) -> InclusionProof` | |
| `.diff(other) -> tuple[int, ...]` | Indices of differing leaves — the localisation primitive |

`hash_leaf(index, data)` and `hash_node(left, right)` implement the RFC 6962 construction with the tile index bound into the leaf.

### `InclusionProof`

`.index`, `.leaf_count`, `.path`, and `.compute_root(leaf) -> bytes`. See [`examples/05_selective_disclosure.py`](../examples/05_selective_disclosure.py).

---

## Imaging

| Function | Description |
|---|---|
| `imaging.decode(data) -> DecodedImage` | Decode to canonical RGBA. Rejects non-permitted formats |
| `imaging.encode_png(path) -> bytes` | Re-encode any Pillow-readable image losslessly as PNG |
| `imaging.tiles(image, tile_size) -> list[bytes]` | Raster-order tiles; edges truncated, not padded |
| `imaging.grid_dimensions(w, h, tile_size)` | `(columns, rows)` |
| `imaging.tile_bounds(index, w, h, tile_size)` | `(x0, y0, x1, y1)` |

---

## Errors

`EIFError` is the base. Subclasses: `EIFFormatError`, `EIFCryptoError`, `EIFImageError`, `EIFCanonicalisationError`, `EIFProvenanceError`.

Verification returns a report; these exceptions signal a file that could not be read or written at all.

---

## Constants

`DEFAULT_TILE_SIZE` (64), `PERMITTED_TILE_SIZES` (16, 32, 64, 128), `SIGNATURE_ALGORITHM` (`ES256`), `VERIFICATION_LEVELS`, `__version__`, `__spec_version__`.
