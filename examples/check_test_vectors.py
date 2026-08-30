"""Check this implementation against the shared conformance test vectors.

    python examples/check_test_vectors.py path/to/specification/testvectors

Every EIF implementation should pass this. If you are writing one in another
language, port this script — it is short on purpose — and run it against the
same directory. Disagreement means either your bug, our bug, or an ambiguity
in the specification, and all three are worth an issue.

Exit code 0 means every vector produced the documented verdict.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from eif import EIFFile, PublicKey
from eif.errors import EIFError

LEVELS = ("L1_format", "L2_cryptographic", "L3_temporal", "L4_provenance")


def check_vector(directory: Path, vector: dict, public_key: PublicKey) -> list[str]:
    failures: list[str] = []
    path = directory / vector["file"]
    try:
        report = EIFFile.load(path).verify(expected_public_key=public_key)
    except EIFError as exc:
        return [f"{vector['file']}: unexpectedly failed to load ({exc})"]

    expected = vector["expect"]
    for level in LEVELS:
        if level in expected and report[level]["valid"] is not expected[level]:
            failures.append(
                f"{vector['file']}: {level} is {report[level]['valid']}, "
                f"expected {expected[level]}"
            )
    if "offline_valid" in expected and report["offline_valid"] is not expected["offline_valid"]:
        failures.append(
            f"{vector['file']}: offline_valid is {report['offline_valid']}, "
            f"expected {expected['offline_valid']}"
        )

    if "altered_tiles" in expected:
        actual = sorted(t["index"] for t in report["L2_cryptographic"]["altered_tiles"])
        if actual != sorted(expected["altered_tiles"]):
            failures.append(
                f"{vector['file']}: altered tiles {actual}, "
                f"expected {sorted(expected['altered_tiles'])}"
            )

    for key in ("signature_valid", "structure_intact"):
        if key in expected and report["L2_cryptographic"].get(key) is not expected[key]:
            failures.append(
                f"{vector['file']}: {key} is "
                f"{report['L2_cryptographic'].get(key)}, expected {expected[key]}"
            )
    return failures


def check_reject(directory: Path, reject: dict) -> list[str]:
    path = directory / reject["file"]
    try:
        EIFFile.load(path)
    except EIFError as exc:
        if reject["error"].lower() not in str(exc).lower():
            return [
                f"{reject['file']}: rejected with {str(exc)!r}, "
                f"expected a message containing {reject['error']!r}"
            ]
        return []
    return [f"{reject['file']}: loaded successfully but should have been rejected"]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    directory = Path(argv[1])
    manifest = json.loads((directory / "manifest.json").read_text())
    public_key = PublicKey.load(directory / manifest["public_key"])

    failures: list[str] = []
    total = 0

    for vector in manifest["vectors"]:
        total += 1
        result = check_vector(directory, vector, public_key)
        failures.extend(result)
        print(f"  {'PASS' if not result else 'FAIL'}  {vector['file']}")

    for reject in manifest["rejects"]:
        total += 1
        result = check_reject(directory, reject)
        failures.extend(result)
        print(f"  {'PASS' if not result else 'FAIL'}  {reject['file']}")

    print()
    if failures:
        print(f"{len(failures)} failure(s) across {total} vectors:\n")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"All {total} vectors produced the documented verdict "
          f"(spec {manifest['spec_version']}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
