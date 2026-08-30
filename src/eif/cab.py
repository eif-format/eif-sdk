"""The Capture Attestation Block.

The CAB records the circumstances of capture: when, by what device, under
what software, at what location if any, and — the part that matters most for
fraud — against what server-issued challenge.

The challenge is what separates EIF from a timestamp. A capture pipeline
requests a nonce from the relying party's server immediately before capture
and binds it into the CAB before signing. An image produced any other way
cannot carry a fresh, unused, server-recognised nonce. That is the control
that addresses the recapture attack, in which a fraudster displays a
generated image on a screen and photographs it with a genuine camera: the
photograph is real, the provenance metadata is honest, and the content is
fabricated. Provenance alone cannot catch this. A challenge bound to a
session the relying party opened can.

Location is optional and, when present, carries its own source and accuracy.
A verifier must not treat a location field as trustworthy merely because it
is signed; the signature attests that the capture software asserted it, not
that it is true.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .canonical import canonicalise
from .errors import EIFFormatError


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Device:
    """Identity of the capturing hardware and software."""

    make: str = ""
    model: str = ""
    os: str = ""
    app_id: str = ""
    app_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "app_version": self.app_version,
            "make": self.make,
            "model": self.model,
            "os": self.os,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Device":
        return cls(
            make=data.get("make", ""),
            model=data.get("model", ""),
            os=data.get("os", ""),
            app_id=data.get("app_id", ""),
            app_version=data.get("app_version", ""),
        )


@dataclass
class Location:
    """A geographic assertion made by the capture software.

    Latitude and longitude are strings holding decimal degrees. They are not
    floating-point numbers because signed structures must canonicalise
    identically on every implementation, and float formatting does not.
    """

    latitude: str
    longitude: str
    accuracy_m: int
    source: str = "gps"  # gps | network | fused | manual

    def to_dict(self) -> dict[str, Any]:
        return {
            "accuracy_m": self.accuracy_m,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Location":
        return cls(
            latitude=str(data["latitude"]),
            longitude=str(data["longitude"]),
            accuracy_m=int(data["accuracy_m"]),
            source=data.get("source", "gps"),
        )


@dataclass
class CaptureAttestation:
    """The signed record of how an image came to exist."""

    capture_time: str = field(default_factory=_utc_now)
    device: Device = field(default_factory=Device)
    location: Location | None = None
    #: Server-issued challenge bound into this capture. Absent for offline
    #: captures, which a relying party should treat as a lower assurance tier.
    challenge: str | None = None
    #: Identifier for the relying party's capture session, if any.
    session_id: str | None = None
    #: Free-form, non-normative annotations. Excluded from no signature —
    #: everything in the CAB is signed — but carrying no defined meaning.
    annotations: dict[str, Any] = field(default_factory=dict)

    # Populated by the SDK at capture time; not set by callers.
    image_width: int = 0
    image_height: int = 0
    image_format: str = ""
    tile_size: int = 0
    key_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "capture_time": self.capture_time,
            "device": self.device.to_dict(),
            "image": {
                "format": self.image_format,
                "height": self.image_height,
                "tile_size": self.tile_size,
                "width": self.image_width,
            },
            "key_id": self.key_id,
            "spec_version": "1.0",
        }
        if self.location is not None:
            data["location"] = self.location.to_dict()
        if self.challenge is not None:
            data["challenge"] = self.challenge
        if self.session_id is not None:
            data["session_id"] = self.session_id
        if self.annotations:
            data["annotations"] = self.annotations
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CaptureAttestation":
        try:
            image = data["image"]
            return cls(
                capture_time=data["capture_time"],
                device=Device.from_dict(data.get("device", {})),
                location=(
                    Location.from_dict(data["location"]) if "location" in data else None
                ),
                challenge=data.get("challenge"),
                session_id=data.get("session_id"),
                annotations=data.get("annotations", {}),
                image_width=int(image["width"]),
                image_height=int(image["height"]),
                image_format=str(image["format"]),
                tile_size=int(image["tile_size"]),
                key_id=str(data["key_id"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EIFFormatError(f"malformed Capture Attestation Block: {exc}") from exc

    def encode(self) -> bytes:
        return canonicalise(self.to_dict())

    @classmethod
    def decode(cls, payload: bytes) -> "CaptureAttestation":
        from .canonical import parse

        return cls.from_dict(parse(payload))

    def digest(self) -> bytes:
        return hashlib.sha256(self.encode()).digest()
