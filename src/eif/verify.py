"""The verification protocol: L1 through L5.

Verification is layered because the levels answer different questions, need
different inputs, and fail for different reasons. A verifier reports each
level independently rather than collapsing everything into one boolean,
because "this file is invalid" is not an actionable finding for a claims
handler and "tiles 41 and 42 changed after capture" is.

    L1  Format          Is this a well-formed EIF file?
    L2  Cryptographic   Does the seal verify over this CAB, SIL and image?
                        If not, which tiles changed?
    L3  Temporal        Are the timestamps internally coherent and plausible?
    L4  Provenance      Is the chain of custody unbroken?
    L5  Device          Is the signing key attested to real hardware?

L1 through L4 complete with no network access. That is a design requirement,
not an optimisation: evidence has to be verifiable in a courtroom, in an
adjuster's car, and in ten years' time, none of which guarantee a working
connection to somebody's trust service.

L5 requires an external trust anchor and is reported as "not evaluated" when
no attestation verifier is supplied. A file with no hardware attestation is
not invalid — it is lower assurance, and the relying party decides what that
is worth.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from . import imaging
from .constants import (
    DEFAULT_CLOCK_SKEW_TOLERANCE,
    PERMITTED_IMAGE_FORMATS,
    PERMITTED_TILE_SIZES,
    SIGNATURE_ALGORITHM,
)
from .errors import EIFError
from .file import EIFFile, seal_input
from .keys import PublicKey
from .merkle import MerkleTree


class AttestationVerifier(Protocol):
    """Interface for an L5 device-attestation check.

    An implementation validates that the signing key is resident in genuine
    hardware — an Android StrongBox key attestation chain, an iOS App Attest
    assertion, or an enterprise HSM inventory — and returns a verdict.
    """

    def __call__(self, key_id: str, cab: dict[str, Any]) -> dict[str, Any]: ...


def _parse_time(value: str) -> datetime | None:
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def _result(valid: bool | None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"valid": valid}
    out.update(extra)
    return out


def _level_1_format(eif: EIFFile) -> dict[str, Any]:
    findings: list[str] = []
    if eif.sil.tile_size not in PERMITTED_TILE_SIZES:
        findings.append(f"tile size {eif.sil.tile_size} is not a permitted value")
    if eif.cab.tile_size != eif.sil.tile_size:
        findings.append("CAB tile size disagrees with the structural integrity layer")
    if eif.cab.image_format not in PERMITTED_IMAGE_FORMATS:
        findings.append(f"image format {eif.cab.image_format!r} is not permitted in v1.0")
    if eif.seal.algorithm != SIGNATURE_ALGORITHM:
        findings.append(
            f"seal algorithm {eif.seal.algorithm!r} is not {SIGNATURE_ALGORITHM}"
        )
    if len(eif.seal.signature) != 64:
        findings.append("seal signature is not a 64-byte fixed-width ECDSA signature")

    expected_leaves = eif.sil.columns * eif.sil.rows
    if len(eif.sil.leaves) != expected_leaves:
        findings.append(
            f"structural integrity layer declares a {eif.sil.columns}x{eif.sil.rows} "
            f"grid but carries {len(eif.sil.leaves)} leaves"
        )
    columns, rows = imaging.grid_dimensions(
        eif.cab.image_width, eif.cab.image_height, eif.sil.tile_size
    )
    if (columns, rows) != (eif.sil.columns, eif.sil.rows):
        findings.append("tile grid does not match the declared image dimensions")

    if eif.cab.key_id != PublicKey.from_der(eif.seal.public_key_der).key_id:
        findings.append("CAB key_id does not match the public key in the seal")

    return _result(not findings, findings=findings)


def _level_2_cryptographic(eif: EIFFile, localise: bool) -> dict[str, Any]:
    findings: list[str] = []
    altered_tiles: list[dict[str, Any]] = []

    try:
        public_key = PublicKey.from_der(eif.seal.public_key_der)
    except EIFError as exc:
        return _result(False, findings=[f"seal public key is unusable: {exc}"],
                       altered_tiles=[])

    image_digest = hashlib.sha256(eif.image_data).digest()
    sealed_root = eif.sil.root

    signature_ok = public_key.verify(
        eif.seal.signature, seal_input(eif.cab.digest(), sealed_root, image_digest)
    )
    if not signature_ok:
        findings.append(
            "seal signature does not verify over this CAB, structural integrity "
            "layer and image data"
        )

    # Recompute the tile tree from the image actually present in the file. If
    # it disagrees with the sealed tree, report exactly which tiles differ.
    recomputed_root_matches = False
    try:
        decoded = imaging.decode(eif.image_data)
    except EIFError as exc:
        findings.append(f"image data could not be decoded for tile recomputation: {exc}")
    else:
        if (decoded.width, decoded.height) != (eif.cab.image_width, eif.cab.image_height):
            findings.append(
                "decoded image dimensions do not match the Capture Attestation Block"
            )
        else:
            from .file import StructuralIntegrityLayer

            rebuilt = StructuralIntegrityLayer.build(decoded, eif.sil.tile_size)
            recomputed_root_matches = rebuilt.root == sealed_root
            if not recomputed_root_matches:
                findings.append("recomputed tile tree does not match the sealed root")
                if localise:
                    changed = MerkleTree(list(eif.sil.leaves)).diff(rebuilt.tree)
                    for index in changed:
                        try:
                            x0, y0, x1, y1 = imaging.tile_bounds(
                                index,
                                decoded.width,
                                decoded.height,
                                eif.sil.tile_size,
                            )
                        except IndexError:
                            continue
                        altered_tiles.append(
                            {
                                "index": index,
                                "column": index % eif.sil.columns,
                                "row": index // eif.sil.columns,
                                "bounds": {"x0": x0, "y0": y0, "x1": x1, "y1": y1},
                            }
                        )

    return _result(
        signature_ok and recomputed_root_matches,
        findings=findings,
        signature_valid=signature_ok,
        structure_intact=recomputed_root_matches,
        altered_tiles=altered_tiles,
        altered_tile_count=len(altered_tiles),
        total_tiles=len(eif.sil.leaves),
    )


def _level_3_temporal(eif: EIFFile, now: datetime, tolerance: int) -> dict[str, Any]:
    findings: list[str] = []
    capture_time = _parse_time(eif.cab.capture_time)
    if capture_time is None:
        return _result(False, findings=["capture_time is not a valid RFC 3339 UTC timestamp"])

    if capture_time > now + timedelta(seconds=tolerance):
        findings.append(
            f"capture_time is {int((capture_time - now).total_seconds())}s in the future"
        )

    previous = capture_time
    for entry in eif.provenance.entries:
        entry_time = _parse_time(entry.timestamp)
        if entry_time is None:
            findings.append(f"provenance entry {entry.seq} has an invalid timestamp")
            continue
        if entry_time + timedelta(seconds=tolerance) < previous:
            findings.append(
                f"provenance entry {entry.seq} is timestamped before the event it follows"
            )
        if entry_time > now + timedelta(seconds=tolerance):
            findings.append(f"provenance entry {entry.seq} is timestamped in the future")
        previous = max(previous, entry_time)

    return _result(
        not findings,
        findings=findings,
        capture_time=eif.cab.capture_time,
        age_seconds=int((now - capture_time).total_seconds()),
    )


def _level_4_provenance(
    eif: EIFFile, public_keys: dict[str, PublicKey] | None
) -> dict[str, Any]:
    findings = list(eif.provenance.validate(public_keys))
    genesis_ok = eif.provenance.genesis_hash == eif.seal.digest()
    if not genesis_ok:
        findings.insert(
            0,
            {
                "seq": -1,
                "issue": "genesis_mismatch",
                "detail": "the chain does not link back to this file's seal",
            },
        )
    blocking = [f for f in findings if f["issue"] != "unverified_signature"]
    return _result(
        not blocking,
        findings=findings,
        entry_count=len(eif.provenance.entries),
        chain_head=eif.provenance.head_hash(),
    )


def _level_5_device(
    eif: EIFFile, verifier: AttestationVerifier | None
) -> dict[str, Any]:
    if verifier is None:
        return _result(
            None,
            evaluated=False,
            detail=(
                "no attestation verifier supplied; hardware residency of the "
                "signing key was not checked"
            ),
        )
    try:
        outcome = verifier(eif.cab.key_id, eif.cab.to_dict())
    except Exception as exc:  # noqa: BLE001 - see below
        # Deliberately broad. The verifier is caller-supplied code reaching an
        # external trust anchor, and it may fail in ways this library cannot
        # anticipate. A failure there must degrade L5 to "failed" and leave
        # L1-L4 intact, not abort the whole report.
        return _result(False, evaluated=True, detail=f"attestation verifier failed: {exc}")
    return _result(bool(outcome.get("valid")), evaluated=True, **{
        k: v for k, v in outcome.items() if k != "valid"
    })


def verify(
    eif: EIFFile,
    expected_public_key: PublicKey | None = None,
    provenance_keys: dict[str, PublicKey] | None = None,
    attestation_verifier: AttestationVerifier | None = None,
    localise_tampering: bool = True,
    clock_skew_tolerance: int = DEFAULT_CLOCK_SKEW_TOLERANCE,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run the full verification protocol and return a structured report.

    ``expected_public_key`` pins the file to a key the relying party already
    trusts. Without it, L2 confirms only that the file is internally
    consistent and signed by *whoever* holds the key inside it — which is a
    meaningful integrity check but not an identity check. Pin the key.
    """
    now = now or datetime.now(timezone.utc)
    report: dict[str, Any] = {
        "spec_version": "1.0",
        "key_id": eif.cab.key_id,
        "image_hash": eif.image_hash,
    }

    report["L1_format"] = _level_1_format(eif)
    report["L2_cryptographic"] = _level_2_cryptographic(eif, localise_tampering)
    report["L3_temporal"] = _level_3_temporal(eif, now, clock_skew_tolerance)
    report["L4_provenance"] = _level_4_provenance(eif, provenance_keys)
    report["L5_device"] = _level_5_device(eif, attestation_verifier)

    if expected_public_key is not None:
        matches = expected_public_key.key_id == eif.cab.key_id
        report["key_pinning"] = _result(
            matches,
            detail=(
                "the file is signed by the expected key"
                if matches
                else "the file is signed by a different key than the one supplied"
            ),
        )
        if not matches:
            report["L2_cryptographic"]["valid"] = False
            report["L2_cryptographic"]["findings"].append(
                "signing key does not match the pinned key"
            )

    offline_levels = [
        report["L1_format"],
        report["L2_cryptographic"],
        report["L3_temporal"],
        report["L4_provenance"],
    ]
    report["offline_valid"] = all(level["valid"] for level in offline_levels)
    report["valid"] = report["offline_valid"] and report["L5_device"]["valid"] is not False
    if expected_public_key is not None and not report["key_pinning"]["valid"]:
        report["valid"] = False
        report["offline_valid"] = False
    return report


def summarise(report: dict[str, Any]) -> str:
    """Render a verification report as human-readable text."""
    lines: list[str] = []
    verdict = "VALID" if report.get("valid") else "NOT VALID"
    lines.append(f"Verification result: {verdict}")
    lines.append(f"  Key ID: {report.get('key_id', '')[:16]}...")
    if "key_pinning" in report:
        pinned = report["key_pinning"]["valid"]
        lines.append(f"  {'Key pinning':<20} {'pass' if pinned else 'FAIL'}")
    labels = {
        "L1_format": "L1  Format",
        "L2_cryptographic": "L2  Cryptographic",
        "L3_temporal": "L3  Temporal",
        "L4_provenance": "L4  Provenance",
        "L5_device": "L5  Device",
    }
    for key, label in labels.items():
        level = report.get(key, {})
        state = level.get("valid")
        mark = "pass" if state is True else ("not evaluated" if state is None else "FAIL")
        lines.append(f"  {label:<20} {mark}")
        # When the level passed, anything recorded is informational rather than
        # a fault. Marking the difference matters: an operator who sees bullet
        # points under a passing check learns to ignore bullet points.
        prefix = "note:" if state is not False else "-"
        for finding in level.get("findings", []):
            text = finding if isinstance(finding, str) else finding.get("detail", str(finding))
            lines.append(f"      {prefix} {text}")
    tiles = report.get("L2_cryptographic", {}).get("altered_tiles", [])
    if tiles:
        lines.append("")
        lines.append(
            f"  Tamper localisation: {len(tiles)} of "
            f"{report['L2_cryptographic'].get('total_tiles')} tiles altered"
        )
        for tile in tiles[:12]:
            b = tile["bounds"]
            lines.append(
                f"      tile {tile['index']:>5}  "
                f"(col {tile['column']}, row {tile['row']})  "
                f"pixels [{b['x0']},{b['y0']}]-[{b['x1']},{b['y1']}]"
            )
        if len(tiles) > 12:
            lines.append(f"      ... and {len(tiles) - 12} more")
    return "\n".join(lines)
