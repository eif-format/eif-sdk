"""L5 device attestation: checking the key lives in real hardware.

    python examples/06_device_attestation.py

L1 to L4 establish that a file is internally consistent and signed by a
particular key. They cannot tell you whether that key sits in a phone's
StrongBox or in a text file on a fraudster's laptop. That is L5, it needs an
external trust anchor, and the SDK deliberately ships no implementation —
the trust anchor is yours, not ours.

This example implements a toy verifier against an enrolled-device registry to
show the interface. A production verifier would validate an Android Key
Attestation certificate chain to a Google root, or an iOS App Attest
assertion, and check the attested security level and boot state.
"""

from eif import CaptureAttestation, Device, EIFFile, KeyPair, summarise

from _support import synthetic_png, workdir


class DeviceRegistry:
    """Enrolled devices whose keys were attested at provisioning time."""

    def __init__(self) -> None:
        self._devices: dict[str, dict] = {}

    def enrol(self, key_id: str, *, security_level: str, model: str) -> None:
        self._devices[key_id] = {"security_level": security_level, "model": model}

    def __call__(self, key_id: str, cab: dict) -> dict:
        record = self._devices.get(key_id)
        if record is None:
            return {"valid": False, "reason": "key is not enrolled on any known device"}
        if record["security_level"] not in ("strongbox", "tee", "secure_enclave"):
            return {
                "valid": False,
                "reason": f"key security level {record['security_level']!r} is software-only",
            }
        claimed = cab.get("device", {}).get("model", "")
        if claimed and claimed != record["model"]:
            return {
                "valid": False,
                "reason": f"CAB claims model {claimed!r}, registry has {record['model']!r}",
            }
        return {"valid": True, "security_level": record["security_level"],
                "model": record["model"]}


def seal(keypair: KeyPair, model: str) -> EIFFile:
    return EIFFile.capture(
        synthetic_png(160, 120),
        CaptureAttestation(
            device=Device(make="Acme", model=model, app_id="com.example.claims"),
            challenge="srv-nonce-3311",
        ),
        keypair,
    )


def main() -> None:
    workdir("06_attestation")
    registry = DeviceRegistry()

    enrolled = KeyPair.generate()
    registry.enrol(enrolled.key_id, security_level="strongbox", model="Field-1")
    unknown = KeyPair.generate()
    software = KeyPair.generate()
    registry.enrol(software.key_id, security_level="software", model="Field-1")

    print("Case 1 — hardware-backed key on an enrolled device")
    report = seal(enrolled, "Field-1").verify(attestation_verifier=registry)
    print(summarise(report))
    print()

    print("Case 2 — a valid file signed by a key nobody enrolled")
    report = seal(unknown, "Field-1").verify(attestation_verifier=registry)
    print(f"  offline levels (L1-L4) : {report['offline_valid']}")
    print(f"  L5 device              : {report['L5_device']['valid']} "
          f"— {report['L5_device'].get('reason')}")
    print()

    print("Case 3 — an enrolled device whose key is software-only")
    report = seal(software, "Field-1").verify(attestation_verifier=registry)
    print(f"  L5 device              : {report['L5_device']['valid']} "
          f"— {report['L5_device'].get('reason')}")
    print()

    print("Case 4 — no verifier supplied")
    report = seal(enrolled, "Field-1").verify()
    print(f"  L5 device              : {report['L5_device']['valid']} (not evaluated)")
    print()
    print("Case 2 is worth sitting with. The file is cryptographically perfect.")
    print("L1 to L4 all pass. What L5 adds is the question those levels cannot")
    print("ask: is this key one we ever trusted? A relying party that never")
    print("enrols devices is running a system where any key is as good as any")
    print("other, and no amount of signature checking fixes that.")


if __name__ == "__main__":
    main()
