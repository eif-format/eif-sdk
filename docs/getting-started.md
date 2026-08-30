# Getting started

## Install

```bash
pip install eif-sdk
```

Requires Python 3.9 or later. Two dependencies: `cryptography` and `Pillow`.

## Generate a key

```bash
eif keygen --out signing-key.pem
```

This writes `signing-key.pem` (private) and `signing-key.pub.pem` (public), and prints the key ID — the SHA-256 of the DER public key, which is how a key is identified everywhere in the format.

**This is a software key.** It is right for development and wrong for production. In a real deployment the private key lives in a TEE, a Secure Enclave, or a StrongBox-backed Android keystore and never leaves. Everything EIF guarantees reduces to control of that key.

Add `*.pem` to `.gitignore` before you do anything else.

## Seal an image

```bash
eif capture damage.png --key signing-key.pem --challenge srv-nonce-7f3a
```

v1.0 accepts PNG. If you pass another format the CLI re-encodes it losslessly first — convenient for experimenting, but understand what it means: converting an existing JPEG produces an attestation saying *this pixel buffer was sealed at this time by this key*, and nothing about where the JPEG came from. Sealing is not laundering.

## Verify

```bash
eif verify damage.eif --key signing-key.pub.pem
```

```
Verification result: VALID
  Key pinning          pass
  L1  Format           pass
  L2  Cryptographic    pass
  L3  Temporal         pass
  L4  Provenance       pass
  L5  Device           not evaluated
```

**Always pass `--key`.** Without it, verification confirms the file is internally consistent and was signed by whoever holds the key inside it — which an attacker who generates a fresh key satisfies trivially. Unpinned verification is an integrity check, not an authenticity check.

## See localisation work

```bash
eif tamper-test damage.eif --x 300 --y 200 --width 80 --height 60
```

The altered region is reported as tile indices with pixel bounds. Run it once; it is the clearest explanation of what the format does.

## From Python

```python
from eif import CaptureAttestation, Device, EIFFile, KeyPair, Location, imaging

keypair = KeyPair.generate()

attestation = CaptureAttestation(
    device=Device(
        make="Acme", model="Field-1", os="Android 15",
        app_id="com.example.claims", app_version="2.3.0",
    ),
    location=Location(latitude="12.9716", longitude="77.5946", accuracy_m=8),
    challenge="srv-nonce-7f3a",
    session_id="claim-2026-0041",
)

sealed = EIFFile.capture(imaging.encode_png("damage.jpg"), attestation, keypair)
sealed.save("damage.eif")

report = EIFFile.load("damage.eif").verify(expected_public_key=keypair.public_key)
if not report["valid"]:
    for tile in report["L2_cryptographic"]["altered_tiles"]:
        print(tile["bounds"])
```

Note that latitude and longitude are **strings**. Floating-point values are prohibited in signed structures because shortest round-trip float formatting differs across platforms, which would produce signatures that verify on one machine and fail on another — indistinguishable from tampering.

## Reading the report

`verify()` returns a dictionary, never raises on an invalid file, and reports each level independently:

```python
report["valid"]                                  # overall, including L5
report["offline_valid"]                          # L1-L4 only
report["L2_cryptographic"]["signature_valid"]    # was the seal altered?
report["L2_cryptographic"]["structure_intact"]   # were the pixels altered?
report["L2_cryptographic"]["altered_tiles"]      # which regions
report["L4_provenance"]["findings"]              # chain issues
report["L5_device"]["valid"]                     # True / False / None
```

`L5_device.valid` is `None` when no attestation verifier was supplied. Treat `None` as "not evaluated", never as a pass.

## Next

- [Integration guide](integration-guide.md) — challenges, key enrolment, what to store
- [Examples](../examples/) — six runnable programs
- [Threat model](https://github.com/eif-format/specification/blob/main/spec/Threat_Model.md) — read before deploying
