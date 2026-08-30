# Integration guide

Wiring EIF into a claims, lending or inspection workflow. This document is about the parts that sit **outside** the format, because those are where deployments actually succeed or fail.

The format gives you integrity. Identity, session binding and hardware assurance come from what you build around it. A deployment that seals files and never enrols keys is running a system where any key is as good as any other, and no amount of signature checking fixes that.

---

## 1. The shape of a deployment

```
  Capture device                  Your server                    Case system
  ─────────────                   ───────────                    ───────────
  1. request session      ───▶    issue nonce, open session
  2. capture + seal
  3. submit .eif          ───▶    verify L1–L4, pin key
                                  redeem nonce
                                  run L5 against enrolment
                                  ──────────────────────▶        store .eif
                                                                 append custody entries
```

Four things are yours, not the format's:

| Yours | Why |
|---|---|
| **Key enrolment** | Deciding which keys you trust. Without it, verification proves integrity but not identity. |
| **Challenge issuance and redemption** | The only defence against recapture. |
| **L5 attestation verification** | Establishing the key is in real hardware. |
| **Policy on failure** | Deciding what a failed level means for a claim. |

---

## 2. Key enrolment

Enrol a device once, at provisioning, and record its key ID against whatever identity matters to you — a surveyor, a branch, a fleet device.

```python
# At provisioning. The device generates its key in hardware and sends the
# public half plus a platform attestation. You verify the attestation, then
# store the key ID.
registry.enrol(
    key_id=public_key.key_id,
    subject="surveyor:4471",
    security_level="strongbox",
    attested_at=now,
)
```

At verification, pin:

```python
enrolled = registry.public_key_for(submission.key_id)
if enrolled is None:
    return reject("submission signed by an unenrolled key")

report = eif.verify(expected_public_key=enrolled)
```

**Rotation and revocation are yours to design.** Devices are lost, replaced and compromised. Keep the enrolment record with validity dates so that a file sealed last year by a key you have since revoked can still be evaluated against the state of the world at capture time rather than today. Revoking a key should not silently invalidate a year of legitimate evidence.

---

## 3. Challenges

The single control against a real camera photographing a generated image on a screen. Without it that attack is free.

**Issue** on the request that immediately precedes capture:

```python
nonce = secrets.token_hex(16)          # at least 128 bits
store.put(nonce, session_id=claim_id, issued_at=now, ttl=120)
```

**Bind** in the capture application:

```python
attestation = CaptureAttestation(challenge=nonce, session_id=claim_id, ...)
```

**Redeem** exactly once on submission:

```python
record = store.pop(nonce)              # atomic; a nonce is spent on read
if record is None:                         reject("unknown or already-used challenge")
if record.session_id != submitted_session:  reject("challenge belongs to another claim")
if now - record.issued_at > record.ttl:     reject("challenge expired")
```

Practical notes:

- **Keep the window short.** Two minutes is generous. The window is exactly how long an attacker has to stage a screen capture.
- **Redemption must be atomic.** A nonce redeemable twice under concurrent submission is a nonce that is not single-use.
- **Handle offline capture explicitly.** Field surveyors lose signal. If you allow it, decide in advance that unchallenged captures are a lower tier — sampled for manual review, capped by value — rather than discovering after the fact that half your evidence has no session binding.
- **A redeemed challenge is not proof of a genuine scene.** It proves the capture happened inside a session you opened, on a provisioned device, within the window. That defeats offline bulk fabrication. It does not defeat someone doing it live.

---

## 4. L5 device attestation

The SDK ships no attestation verifier because the trust anchor is yours. Supply a callable:

```python
def verify_attestation(key_id: str, cab: dict) -> dict:
    record = registry.get(key_id)
    if record is None:
        return {"valid": False, "reason": "key not enrolled"}
    if record.security_level not in ("strongbox", "tee", "secure_enclave"):
        return {"valid": False, "reason": "key is software-only"}
    return {"valid": True, "security_level": record.security_level}

report = eif.verify(
    expected_public_key=enrolled,
    attestation_verifier=verify_attestation,
)
```

A production verifier validates an Android Key Attestation certificate chain to a Google root, or an iOS App Attest assertion, and checks the attested security level, boot state and app identity. The example above assumes that work happened at enrolment, which is a reasonable design — attest once, trust the record afterwards — but be clear that it is what you are doing.

---

## 5. Custody entries

Append an entry at each real handling event, signed by the actor:

```python
eif.provenance.append(
    action="received", actor="adjuster:4471",
    detail={"queue": "motor-fasttrack"}, keypair=adjuster_key,
)
eif.save(path)
```

Guidance:

- **Sign entries.** An unsigned entry is protected against later alteration but attributes nothing.
- **Use a stable action vocabulary** — `received`, `reviewed`, `escalated`, `exported`, `disclosed`. Free-text actions become unqueryable within a year.
- **Do not put personal data in `detail`.** It is signed, so it cannot be removed later without breaking the chain. That is a real problem when a deletion request arrives.
- **The chain records what you record.** It cannot detect a handler who never appends.

---

## 6. Storage and retention

Store the `.eif` file as the evidentiary record. Do not store only the extracted image and a verification result — the result is a claim about the file, and a year later nobody can re-derive it.

**Do not put EIF files through anything that re-encodes.** Image CDNs, email gateways, thumbnail pipelines and document management systems that "optimise" attachments all destroy the file. Store the original; generate derivatives separately for display.

Retain the verification report alongside the file, with the enrolment state at the time of verification. Re-verifying in five years tells you the file is intact; it does not tell you what you knew about the key on the day you paid the claim.

**These files are personal data.** They carry device model, timestamps, and often precise location. Apply the same retention, access control and deletion policy you apply to any other claim evidence. Note the tension with the chain: signed custody entries cannot be selectively erased. Design for that before someone exercises a deletion right, not after.

---

## 7. Policy on failure

This is the part most likely to cause real harm if you get it wrong.

**A verification failure is a trigger to investigate, not a fraud determination.** Corrupted storage, a device with the wrong timezone, and a non-conformant third-party implementation all produce failures that look identical to tampering at first glance. A system that auto-denies on failure will produce false accusations against real customers, and that is a worse outcome than the fraud it prevents.

A workable default:

| Outcome | Action |
|---|---|
| L1–L4 pass, key pinned, challenge redeemed, L5 pass | Straight-through |
| L1–L4 pass, key pinned, challenge redeemed | Straight-through below a value threshold |
| L1–L4 pass, key pinned, no challenge | Manual review, or sample |
| L3 fails only | Almost always a device clock. Check the device, do not flag the customer |
| L2 fails, structure broken | Investigate. The localisation output tells the investigator where to look |
| L2 fails, signature only | Investigate as a systems issue first — this pattern often means a tool in your own pipeline rewrote the file |
| L1 fails | Systems issue. Corruption or a non-conformant producer |

Keep a human in the loop for any outcome that affects a customer adversely, and record the localisation output in the file so a decision can be explained later.

---

## 8. Rollout

Run EIF **alongside** your existing process before it gates anything:

1. **Shadow.** Seal captures, verify, record outcomes, change nothing. You will find clock skew, re-encoding pipelines you did not know about, and devices that fail enrolment. Better now than during a dispute.
2. **Tier.** Use verification to route: verified captures straight through, unverified to existing review. No customer is worse off than before.
3. **Gate.** Only once shadow-mode false-positive rates are understood, and only above a value threshold.

Measure the false-positive rate explicitly. It is the number that determines whether staff trust the system, and a control that staff learn to click past is worse than no control.

---

## 9. Before you go live

- [ ] Keys generated in hardware, never software, on production devices
- [ ] Every device enrolled; verification pins the enrolled key
- [ ] Challenges issued per session, short TTL, atomic single-use redemption
- [ ] Offline-capture policy decided and written down
- [ ] L5 verifier implemented against a real trust anchor
- [ ] No re-encoding anywhere in the storage path
- [ ] `.eif` retained as the record, with the verification report
- [ ] Failure policy reviewed by whoever owns customer outcomes, not only by engineering
- [ ] [Threat model](https://github.com/eif-format/specification/blob/main/spec/Threat_Model.md) read, including section 4
- [ ] Files handled as personal data, with the chain-vs-erasure tension addressed
