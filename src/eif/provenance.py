"""The provenance chain: append-only chain of custody.

Every handling event after capture — received by an adjuster, exported to a
case file, reviewed, transferred to a third party — appends an entry. Each
entry commits to the hash of the entry before it, and the first entry commits
to the seal. Removing or reordering an entry breaks every hash after it.

Each entry is individually signed by the actor that appended it, so the chain
records not just what happened but who asserted it. An unsigned entry is
permitted and is reported as unsigned rather than rejected; a chain of
unsigned entries still detects tampering with the sequence, it just does not
attribute it.

Note what the chain does and does not prove. It proves that the sequence of
recorded events has not been altered since it was recorded. It does not prove
that every real event was recorded. An actor who never appends an entry leaves
no trace, which is why chain of custody is a procedural control supported by
cryptography rather than a cryptographic control on its own.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .canonical import canonicalise, parse
from .constants import PROVENANCE_DOMAIN
from .errors import EIFFormatError, EIFProvenanceError
from .keys import KeyPair, PublicKey


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ProvenanceEntry:
    """One link in the chain of custody."""

    seq: int
    action: str
    actor: str
    timestamp: str = field(default_factory=_utc_now)
    detail: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    entry_hash: str = ""
    signature: str | None = None
    key_id: str | None = None

    def _signing_body(self) -> dict[str, Any]:
        """The fields covered by the entry hash, in canonical form."""
        body: dict[str, Any] = {
            "action": self.action,
            "actor": self.actor,
            "prev_hash": self.prev_hash,
            "seq": self.seq,
            "timestamp": self.timestamp,
        }
        if self.detail:
            body["detail"] = self.detail
        if self.key_id:
            body["key_id"] = self.key_id
        return body

    def compute_hash(self) -> str:
        return hashlib.sha256(
            PROVENANCE_DOMAIN + canonicalise(self._signing_body())
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        data = dict(self._signing_body())
        data["entry_hash"] = self.entry_hash
        if self.signature is not None:
            data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProvenanceEntry":
        try:
            return cls(
                seq=int(data["seq"]),
                action=str(data["action"]),
                actor=str(data["actor"]),
                timestamp=str(data["timestamp"]),
                detail=data.get("detail", {}),
                prev_hash=str(data["prev_hash"]),
                entry_hash=str(data["entry_hash"]),
                signature=data.get("signature"),
                key_id=data.get("key_id"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EIFFormatError(f"malformed provenance entry: {exc}") from exc


class ProvenanceChain:
    """An ordered, hash-linked sequence of provenance entries."""

    __slots__ = ("_entries", "_genesis")

    def __init__(self, genesis_hash: str, entries: list[ProvenanceEntry] | None = None):
        self._genesis = genesis_hash
        self._entries: list[ProvenanceEntry] = list(entries or [])

    @property
    def genesis_hash(self) -> str:
        """The hash the first entry links back to: the file's seal digest."""
        return self._genesis

    @property
    def entries(self) -> tuple[ProvenanceEntry, ...]:
        return tuple(self._entries)

    def head_hash(self) -> str:
        return self._entries[-1].entry_hash if self._entries else self._genesis

    def append(
        self,
        action: str,
        actor: str,
        detail: dict[str, Any] | None = None,
        keypair: KeyPair | None = None,
        timestamp: str | None = None,
    ) -> ProvenanceEntry:
        """Append an entry, optionally signed by ``keypair``."""
        if not action or not actor:
            raise EIFProvenanceError("a provenance entry requires an action and an actor")
        entry = ProvenanceEntry(
            seq=len(self._entries),
            action=action,
            actor=actor,
            timestamp=timestamp or _utc_now(),
            detail=detail or {},
            prev_hash=self.head_hash(),
            key_id=keypair.key_id if keypair else None,
        )
        entry.entry_hash = entry.compute_hash()
        if keypair is not None:
            entry.signature = keypair.sign(bytes.fromhex(entry.entry_hash)).hex()
        self._entries.append(entry)
        return entry

    def encode(self) -> bytes:
        return canonicalise(
            {
                "entries": [entry.to_dict() for entry in self._entries],
                "genesis_hash": self._genesis,
            }
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ProvenanceChain":
        data = parse(payload)
        if not isinstance(data, dict) or "genesis_hash" not in data:
            raise EIFFormatError("malformed provenance chain")
        entries = [ProvenanceEntry.from_dict(e) for e in data.get("entries", [])]
        return cls(str(data["genesis_hash"]), entries)

    def validate(
        self, public_keys: dict[str, PublicKey] | None = None
    ) -> list[dict[str, Any]]:
        """Check every link. Returns a list of findings; empty means intact.

        ``public_keys`` maps key IDs to keys for signature checking. Entries
        whose key is not supplied are reported as unverified, not as invalid —
        a verifier that has never seen an adjuster's key cannot conclude the
        entry is forged.
        """
        findings: list[dict[str, Any]] = []
        expected_prev = self._genesis
        for position, entry in enumerate(self._entries):
            if entry.seq != position:
                findings.append(
                    {
                        "seq": entry.seq,
                        "issue": "sequence_mismatch",
                        "detail": f"entry at position {position} declares seq {entry.seq}",
                    }
                )
            if entry.prev_hash != expected_prev:
                findings.append(
                    {"seq": entry.seq, "issue": "broken_link",
                     "detail": "prev_hash does not match the preceding entry"}
                )
            if entry.compute_hash() != entry.entry_hash:
                findings.append(
                    {"seq": entry.seq, "issue": "hash_mismatch",
                     "detail": "entry contents do not match the recorded entry_hash"}
                )
            if entry.signature is not None:
                key = (public_keys or {}).get(entry.key_id or "")
                if key is None:
                    findings.append(
                        {"seq": entry.seq, "issue": "unverified_signature",
                         "detail": f"no public key supplied for key_id {entry.key_id}"}
                    )
                elif not key.verify(
                    bytes.fromhex(entry.signature), bytes.fromhex(entry.entry_hash)
                ):
                    findings.append(
                        {"seq": entry.seq, "issue": "invalid_signature",
                         "detail": "entry signature does not verify"}
                    )
            expected_prev = entry.entry_hash
        return findings
