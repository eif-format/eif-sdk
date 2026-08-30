"""Reference test suite for the EIF SDK.

These tests are also the informal conformance suite. An independent
implementation that passes equivalents of these tests against the shared test
vectors in the specification repository is interoperable with this one.
"""

from __future__ import annotations

import hashlib
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from PIL import Image

from eif import (
    CaptureAttestation,
    Device,
    EIFFile,
    EIFFormatError,
    KeyPair,
    Location,
    MerkleTree,
    ProvenanceChain,
    PublicKey,
    imaging,
)
from eif.canonical import canonicalise
from eif.constants import MAGIC
from eif.errors import EIFCanonicalisationError, EIFImageError
from eif.merkle import hash_leaf


# --- fixtures ----------------------------------------------------------------


def _png(width: int = 256, height: int = 192, seed: int = 7) -> bytes:
    img = Image.new("RGBA", (width, height))
    pixels = img.load()
    value = seed
    for y in range(height):
        for x in range(width):
            value = (value * 1103515245 + 12345) & 0x7FFFFFFF
            pixels[x, y] = (value & 0xFF, (value >> 8) & 0xFF, (value >> 16) & 0xFF, 255)
    buffer = io.BytesIO()
    img.save(buffer, format="PNG", optimize=False)
    return buffer.getvalue()


@pytest.fixture
def image_bytes() -> bytes:
    return _png()


@pytest.fixture
def keypair() -> KeyPair:
    return KeyPair.generate()


@pytest.fixture
def attestation() -> CaptureAttestation:
    return CaptureAttestation(
        device=Device(
            make="Acme", model="Field-1", os="Android 15",
            app_id="com.example.claims", app_version="2.3.0",
        ),
        location=Location(latitude="12.9716", longitude="77.5946", accuracy_m=8),
        challenge="8f14e45fceea167a5a36dedd4bea2543",
        session_id="claim-2026-0041",
    )


@pytest.fixture
def sealed(image_bytes, attestation, keypair) -> EIFFile:
    return EIFFile.capture(image_bytes, attestation, keypair)


# --- canonical serialisation -------------------------------------------------


class TestCanonical:
    def test_key_order_is_irrelevant(self):
        assert canonicalise({"b": 1, "a": 2}) == canonicalise({"a": 2, "b": 1})

    def test_no_insignificant_whitespace(self):
        assert canonicalise({"a": [1, 2]}) == b'{"a":[1,2]}'

    def test_unicode_is_preserved_not_escaped(self):
        assert "ಬೆಂಗಳೂರು" in canonicalise({"city": "ಬೆಂಗಳೂರು"}).decode("utf-8")

    def test_floats_are_rejected(self):
        with pytest.raises(EIFCanonicalisationError):
            canonicalise({"lat": 12.9716})

    def test_unsafe_integers_are_rejected(self):
        with pytest.raises(EIFCanonicalisationError):
            canonicalise({"n": 2**53})


# --- Merkle tree -------------------------------------------------------------


class TestMerkle:
    def test_single_leaf_root_is_the_leaf(self):
        leaf = hash_leaf(0, b"only")
        assert MerkleTree([leaf]).root == leaf

    def test_root_changes_when_any_leaf_changes(self):
        leaves = [hash_leaf(i, bytes([i])) for i in range(9)]
        original = MerkleTree(leaves).root
        leaves[4] = hash_leaf(4, b"different")
        assert MerkleTree(leaves).root != original

    def test_leaf_index_is_bound_into_the_hash(self):
        # Two identical tiles at different positions must not collide, so
        # swapping two tiles is detectable.
        assert hash_leaf(0, b"same") != hash_leaf(1, b"same")

    def test_leaf_and_node_domains_are_separated(self):
        left, right = hash_leaf(0, b"a"), hash_leaf(1, b"b")
        from eif.merkle import hash_node

        assert hash_node(left, right) != hashlib.sha256(left + right).digest()

    @pytest.mark.parametrize("count", [1, 2, 3, 5, 8, 13, 64, 100])
    def test_inclusion_proofs_verify_for_every_leaf(self, count):
        leaves = [hash_leaf(i, bytes([i % 251])) for i in range(count)]
        tree = MerkleTree(leaves)
        for index in range(count):
            proof = tree.inclusion_proof(index)
            assert proof.compute_root(leaves[index]) == tree.root

    def test_diff_reports_exact_changed_indices(self):
        leaves = [hash_leaf(i, bytes([i])) for i in range(20)]
        modified = list(leaves)
        modified[3] = hash_leaf(3, b"x")
        modified[11] = hash_leaf(11, b"y")
        assert MerkleTree(leaves).diff(MerkleTree(modified)) == (3, 11)

    def test_empty_tree_is_rejected(self):
        with pytest.raises(ValueError):
            MerkleTree([])


# --- keys --------------------------------------------------------------------


class TestKeys:
    def test_sign_and_verify_roundtrip(self, keypair):
        signature = keypair.sign(b"message")
        assert len(signature) == 64
        assert keypair.public_key.verify(signature, b"message")

    def test_wrong_message_fails(self, keypair):
        assert not keypair.public_key.verify(keypair.sign(b"a"), b"b")

    def test_wrong_key_fails(self, keypair):
        other = KeyPair.generate()
        assert not other.public_key.verify(keypair.sign(b"m"), b"m")

    def test_malformed_signature_length_is_rejected(self, keypair):
        assert not keypair.public_key.verify(b"\x00" * 63, b"m")

    def test_key_id_is_stable_across_serialisation(self, keypair):
        reloaded = PublicKey.from_pem(keypair.public_key.to_pem())
        assert reloaded.key_id == keypair.key_id

    def test_private_key_pem_roundtrip(self, keypair):
        reloaded = KeyPair.from_pem(keypair.to_pem())
        assert reloaded.key_id == keypair.key_id


# --- imaging -----------------------------------------------------------------


class TestImaging:
    def test_tiles_cover_every_pixel_exactly_once(self, image_bytes):
        decoded = imaging.decode(image_bytes)
        tiles = imaging.tiles(decoded, 64)
        assert sum(len(t) for t in tiles) == decoded.width * decoded.height * 4

    def test_grid_dimensions_handle_partial_edge_tiles(self):
        assert imaging.grid_dimensions(100, 100, 64) == (2, 2)
        assert imaging.grid_dimensions(128, 128, 64) == (2, 2)
        assert imaging.grid_dimensions(129, 65, 64) == (3, 2)

    def test_tile_bounds_are_clipped_at_the_edges(self):
        assert imaging.tile_bounds(3, 100, 100, 64) == (64, 64, 100, 100)

    def test_lossy_formats_are_rejected(self):
        img = Image.new("RGB", (64, 64), (128, 128, 128))
        buffer = io.BytesIO()
        img.save(buffer, format="JPEG")
        with pytest.raises(EIFImageError):
            imaging.decode(buffer.getvalue())

    def test_invalid_tile_size_is_rejected(self, image_bytes):
        with pytest.raises(EIFImageError):
            imaging.tiles(imaging.decode(image_bytes), 48)


# --- capture and container ---------------------------------------------------


class TestCapture:
    def test_file_starts_with_the_magic_signature(self, sealed):
        assert sealed.to_bytes()[:8] == MAGIC

    def test_roundtrip_through_disk(self, sealed, tmp_path):
        path = tmp_path / "a.eif"
        sealed.save(path)
        loaded = EIFFile.load(path)
        assert loaded.image_hash == sealed.image_hash
        assert loaded.sil.root == sealed.sil.root
        assert loaded.cab.challenge == sealed.cab.challenge

    def test_attestation_is_populated_at_capture(self, sealed, keypair):
        assert sealed.cab.image_width == 256
        assert sealed.cab.image_height == 192
        assert sealed.cab.tile_size == 64
        assert sealed.cab.key_id == keypair.key_id

    def test_embedded_image_is_byte_identical(self, sealed, image_bytes):
        assert sealed.image_data == image_bytes

    def test_capture_creates_a_genesis_provenance_entry(self, sealed):
        assert len(sealed.provenance.entries) == 1
        assert sealed.provenance.entries[0].action == "capture"

    def test_not_an_eif_file_is_rejected(self, tmp_path):
        path = tmp_path / "fake.eif"
        path.write_bytes(b"NOTANEIFFILE" + b"\x00" * 32)
        with pytest.raises(EIFFormatError, match="not an EIF file"):
            EIFFile.load(path)

    def test_truncated_file_is_rejected(self, sealed, tmp_path):
        path = tmp_path / "cut.eif"
        path.write_bytes(sealed.to_bytes()[:64])
        with pytest.raises(EIFFormatError):
            EIFFile.load(path)

    def test_crc_corruption_is_detected(self, sealed):
        data = bytearray(sealed.to_bytes())
        data[-20] ^= 0xFF  # flip a bit inside the image chunk payload
        with pytest.raises(EIFFormatError, match="CRC"):
            EIFFile.from_bytes(bytes(data))


# --- verification ------------------------------------------------------------


class TestVerification:
    def test_untampered_file_passes_all_offline_levels(self, sealed, keypair):
        report = sealed.verify(expected_public_key=keypair.public_key)
        assert report["L1_format"]["valid"] is True
        assert report["L2_cryptographic"]["valid"] is True
        assert report["L3_temporal"]["valid"] is True
        assert report["L4_provenance"]["valid"] is True
        assert report["offline_valid"] is True
        assert report["valid"] is True

    def test_l5_is_not_evaluated_without_a_verifier(self, sealed):
        assert sealed.verify()["L5_device"]["valid"] is None

    def test_l5_uses_a_supplied_verifier(self, sealed):
        report = sealed.verify(attestation_verifier=lambda key_id, cab: {"valid": True})
        assert report["L5_device"]["valid"] is True

    def test_l5_verifier_exception_does_not_crash_the_report(self, sealed):
        def boom(key_id, cab):
            raise RuntimeError("attestation service unreachable")

        report = sealed.verify(attestation_verifier=boom)
        assert report["L5_device"]["valid"] is False
        assert report["L1_format"]["valid"] is True

    def test_pinning_the_wrong_key_fails(self, sealed):
        report = sealed.verify(expected_public_key=KeyPair.generate().public_key)
        assert report["key_pinning"]["valid"] is False
        assert report["valid"] is False

    def test_substituted_image_fails_l2(self, sealed, tmp_path):
        sealed.image_data = _png(seed=99)
        path = tmp_path / "swapped.eif"
        sealed.save(path)
        report = EIFFile.load(path).verify()
        assert report["L2_cryptographic"]["valid"] is False

    def test_edited_cab_fails_l2(self, sealed, tmp_path):
        sealed.cab.capture_time = "2020-01-01T00:00:00Z"
        path = tmp_path / "edited.eif"
        sealed.save(path)
        report = EIFFile.load(path).verify()
        assert report["L2_cryptographic"]["signature_valid"] is False

    def test_future_timestamp_fails_l3(self, image_bytes, keypair):
        future = datetime.now(timezone.utc) + timedelta(days=2)
        att = CaptureAttestation(capture_time=future.strftime("%Y-%m-%dT%H:%M:%SZ"))
        eif = EIFFile.capture(image_bytes, att, keypair)
        assert eif.verify()["L3_temporal"]["valid"] is False

    def test_report_is_json_serialisable(self, sealed):
        json.dumps(sealed.verify(), default=str)


class TestTamperLocalisation:
    """The property that distinguishes EIF from a whole-file hash."""

    def _tamper(self, sealed, box, colour=(255, 0, 0, 255)):
        with Image.open(io.BytesIO(sealed.image_data)) as img:
            edited = img.convert("RGBA")
            x0, y0, x1, y1 = box
            for y in range(y0, y1):
                for x in range(x0, x1):
                    edited.putpixel((x, y), colour)
            buffer = io.BytesIO()
            edited.save(buffer, format="PNG", optimize=False)
        sealed.image_data = buffer.getvalue()
        return sealed

    def test_altered_region_is_localised_to_the_right_tiles(self, sealed):
        # Image is 256x192 with 64px tiles: a 4x3 grid.
        # Overwrite pixels [70,70]-[100,100], which lie in tile (col 1, row 1),
        # i.e. raster index 5.
        report = self._tamper(sealed, (70, 70, 100, 100)).verify()
        assert report["L2_cryptographic"]["valid"] is False
        indices = {t["index"] for t in report["L2_cryptographic"]["altered_tiles"]}
        assert indices == {5}

    def test_localisation_reports_pixel_bounds(self, sealed):
        report = self._tamper(sealed, (70, 70, 100, 100)).verify()
        tile = report["L2_cryptographic"]["altered_tiles"][0]
        assert tile["column"] == 1 and tile["row"] == 1
        assert tile["bounds"] == {"x0": 64, "y0": 64, "x1": 128, "y1": 128}

    def test_edit_spanning_a_tile_boundary_reports_both_tiles(self, sealed):
        report = self._tamper(sealed, (60, 70, 70, 80)).verify()
        indices = {t["index"] for t in report["L2_cryptographic"]["altered_tiles"]}
        assert indices == {4, 5}

    def test_untouched_tiles_are_not_reported(self, sealed):
        report = self._tamper(sealed, (70, 70, 100, 100)).verify()
        assert report["L2_cryptographic"]["altered_tile_count"] == 1
        assert report["L2_cryptographic"]["total_tiles"] == 12

    def test_single_pixel_change_is_detected(self, sealed):
        report = self._tamper(sealed, (200, 150, 201, 151)).verify()
        assert report["L2_cryptographic"]["valid"] is False
        assert report["L2_cryptographic"]["altered_tile_count"] == 1


# --- provenance --------------------------------------------------------------


class TestProvenance:
    def test_appended_entries_chain_correctly(self, sealed, keypair):
        sealed.provenance.append("received", "adjuster:4471", keypair=keypair)
        sealed.provenance.append("reviewed", "siu:88", keypair=keypair)
        keys = {keypair.key_id: keypair.public_key}
        assert sealed.provenance.validate(keys) == []

    def test_chain_survives_a_save_load_cycle(self, sealed, keypair, tmp_path):
        sealed.provenance.append("received", "adjuster:4471", keypair=keypair)
        path = tmp_path / "chain.eif"
        sealed.save(path)
        loaded = EIFFile.load(path)
        report = loaded.verify(provenance_keys={keypair.key_id: keypair.public_key})
        assert report["L4_provenance"]["valid"] is True
        assert report["L4_provenance"]["entry_count"] == 2

    def test_removing_an_entry_breaks_the_chain(self, sealed, keypair):
        sealed.provenance.append("received", "adjuster:4471", keypair=keypair)
        sealed.provenance.append("reviewed", "siu:88", keypair=keypair)
        entries = list(sealed.provenance.entries)
        del entries[1]
        broken = ProvenanceChain(sealed.provenance.genesis_hash, entries)
        issues = {f["issue"] for f in broken.validate()}
        assert "broken_link" in issues or "sequence_mismatch" in issues

    def test_editing_an_entry_breaks_its_hash(self, sealed, keypair):
        sealed.provenance.append("received", "adjuster:4471", keypair=keypair)
        entries = list(sealed.provenance.entries)
        entries[1].actor = "someone-else"
        broken = ProvenanceChain(sealed.provenance.genesis_hash, entries)
        assert "hash_mismatch" in {f["issue"] for f in broken.validate()}

    def test_chain_not_linked_to_this_seal_fails_l4(self, sealed):
        sealed.provenance = ProvenanceChain(genesis_hash="00" * 32)
        assert sealed.verify()["L4_provenance"]["valid"] is False

    def test_unsigned_entry_is_reported_but_not_fatal(self, sealed):
        sealed.provenance.append("exported", "case-system")
        report = sealed.verify()
        assert report["L4_provenance"]["valid"] is True

    def test_unknown_signing_key_is_reported_as_unverified(self, sealed, keypair):
        sealed.provenance.append("received", "adjuster:4471", keypair=keypair)
        issues = {f["issue"] for f in sealed.provenance.validate({})}
        assert issues == {"unverified_signature"}


# --- CLI ---------------------------------------------------------------------


class TestCLI:
    def test_end_to_end_through_the_cli(self, tmp_path, image_bytes, capsys):
        from eif.cli import main

        key = tmp_path / "k.pem"
        png = tmp_path / "img.png"
        out = tmp_path / "img.eif"
        png.write_bytes(image_bytes)

        assert main(["keygen", "--out", str(key)]) == 0
        assert main(["capture", str(png), "--key", str(key), "--out", str(out),
                     "--challenge", "abc123"]) == 0
        assert main(["verify", str(out), "--key", str(tmp_path / "k.pub.pem")]) == 0
        assert main(["inspect", str(out)]) == 0
        captured = capsys.readouterr().out
        assert "Merkle root" in captured
