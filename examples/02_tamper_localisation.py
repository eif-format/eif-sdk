"""Tamper localisation: not just *whether* an image changed, but *where*.

    python examples/02_tamper_localisation.py

This is the property that separates EIF from a whole-file hash. A hash tells
a claims handler "invalid", which is unactionable. A tile map tells them
"the region around the left headlight was altered after capture", which is
a finding they can put in a file.
"""

from eif import CaptureAttestation, Device, EIFFile, KeyPair, summarise

from _support import overwrite_region, synthetic_png, workdir


def main() -> None:
    out = workdir("02_tamper")
    keypair = KeyPair.generate()

    original = synthetic_png(640, 480)
    sealed = EIFFile.capture(
        original,
        CaptureAttestation(
            device=Device(app_id="com.example.claims"),
            challenge="srv-nonce-4412",
        ),
        keypair,
    )
    sealed.save(out / "original.eif")
    print(f"Sealed a 640x480 image as {sealed.sil.columns}x{sealed.sil.rows} "
          f"tiles of {sealed.sil.tile_size}px ({len(sealed.sil.leaves)} tiles)\n")

    # Someone edits the image and puts it back in the container. Note that the
    # attacker here has full write access to the file — this is the strong
    # version of the threat, not a careless one.
    tampered = EIFFile.load(out / "original.eif")
    tampered.image_data = overwrite_region(tampered.image_data, (300, 200, 380, 260))
    tampered.save(out / "tampered.eif")
    print("Edited pixels [300,200]-[380,260] and re-saved the file.\n")

    report = EIFFile.load(out / "tampered.eif").verify(
        expected_public_key=keypair.public_key
    )
    print(summarise(report))

    print()
    altered = report["L2_cryptographic"]["altered_tiles"]
    total = report["L2_cryptographic"]["total_tiles"]
    print(f"{len(altered)} of {total} tiles differ. Everything outside those tiles is")
    print("still covered by the original seal — the damage is bounded and located,")
    print("which is a materially different finding from 'this file is invalid'.")


if __name__ == "__main__":
    main()
