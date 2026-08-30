"""Chain of custody: an append-only record of who handled the evidence.

    python examples/03_chain_of_custody.py

Models a motor claim moving through an insurer: captured in the field,
received by an adjuster, escalated to the special investigations unit,
exported to a case file. Then shows what happens when someone removes an
inconvenient entry.
"""

from eif import CaptureAttestation, Device, EIFFile, KeyPair, ProvenanceChain

from _support import synthetic_png, workdir


def main() -> None:
    out = workdir("03_custody")

    # Each actor holds their own key. The chain records not only that
    # something happened, but who asserted it.
    device_key = KeyPair.generate()
    adjuster_key = KeyPair.generate()
    siu_key = KeyPair.generate()

    directory = {
        device_key.key_id: device_key.public_key,
        adjuster_key.key_id: adjuster_key.public_key,
        siu_key.key_id: siu_key.public_key,
    }

    sealed = EIFFile.capture(
        synthetic_png(320, 240),
        CaptureAttestation(
            device=Device(app_id="com.example.claims", model="Field-1"),
            challenge="srv-nonce-9910",
            session_id="claim-2026-0041",
        ),
        device_key,
    )

    sealed.provenance.append(
        "received", "adjuster:4471",
        detail={"queue": "motor-fasttrack"}, keypair=adjuster_key,
    )
    sealed.provenance.append(
        "escalated", "adjuster:4471",
        detail={"reason": "estimate exceeds threshold"}, keypair=adjuster_key,
    )
    sealed.provenance.append(
        "reviewed", "siu:88",
        detail={"outcome": "no finding"}, keypair=siu_key,
    )
    sealed.provenance.append("exported", "case-system")  # unsigned, on purpose

    path = out / "claim.eif"
    sealed.save(path)

    loaded = EIFFile.load(path)
    print("Chain of custody\n")
    for entry in loaded.provenance.entries:
        mark = "signed  " if entry.signature else "unsigned"
        print(f"  [{entry.seq}] {entry.timestamp}  {mark}  "
              f"{entry.action:<10} {entry.actor}")
    print()

    report = loaded.verify(
        expected_public_key=device_key.public_key, provenance_keys=directory
    )
    print(f"L4 provenance valid : {report['L4_provenance']['valid']}")
    print(f"Entries             : {report['L4_provenance']['entry_count']}")
    print()
    print("The 'exported' entry is unsigned. It is recorded and it is protected")
    print("against later alteration, but it attributes nothing — anyone could")
    print("have written it. That distinction is reported, not hidden.")
    print()

    # Now remove the escalation, as someone with file access might.
    entries = [e for e in loaded.provenance.entries if e.action != "escalated"]
    doctored = ProvenanceChain(loaded.provenance.genesis_hash, entries)
    print("Removing the 'escalated' entry:\n")
    for finding in doctored.validate(directory):
        if finding["issue"] == "unverified_signature":
            continue
        print(f"  entry {finding['seq']}: {finding['issue']} — {finding['detail']}")
    print()
    print("Every entry after the deletion fails, because each one commits to the")
    print("hash of the entry before it. Removing a link cannot be done quietly.")


if __name__ == "__main__":
    main()
