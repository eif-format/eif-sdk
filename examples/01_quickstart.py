"""Quickstart: seal an image, then verify it.

    python examples/01_quickstart.py

This is the smallest complete example. It generates a key, seals a synthetic
image, writes an .eif file, reads it back, and prints the verification report.
"""

from pathlib import Path

from eif import CaptureAttestation, Device, EIFFile, KeyPair, Location, summarise

from _support import synthetic_png, workdir


def main() -> None:
    out = workdir("01_quickstart")

    # 1. A signing key. In production this lives in hardware and never leaves it.
    keypair = KeyPair.generate()
    print(f"Key ID: {keypair.key_id}\n")

    # 2. What the capture pipeline knows about the moment of capture.
    attestation = CaptureAttestation(
        device=Device(
            make="Acme",
            model="Field-1",
            os="Android 15",
            app_id="com.example.claims",
            app_version="2.3.0",
        ),
        location=Location(latitude="12.9716", longitude="77.5946", accuracy_m=8),
        challenge="srv-nonce-7f3a91c4",
        session_id="claim-2026-0041",
    )

    # 3. Seal it.
    image = synthetic_png(640, 480)
    sealed = EIFFile.capture(image, attestation, keypair)
    path = out / "damage.eif"
    sealed.save(path)

    print(f"Wrote {path.name}  ({path.stat().st_size:,} bytes)")
    print(f"Tile grid   : {sealed.sil.columns}x{sealed.sil.rows} @ {sealed.sil.tile_size}px")
    print(f"Merkle root : {sealed.sil.root.hex()}")
    print()

    # 4. Verify, pinning the key we expect. Without the pin, verification
    #    confirms internal consistency but not identity.
    report = EIFFile.load(path).verify(expected_public_key=keypair.public_key)
    print(summarise(report))


if __name__ == "__main__":
    main()
