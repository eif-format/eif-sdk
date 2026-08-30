"""Command line interface: ``eif``.

    eif keygen        --out signing-key.pem
    eif capture       damage.png --key signing-key.pem --out damage.eif
    eif verify        damage.eif [--key public.pem] [--json]
    eif inspect       damage.eif
    eif append        damage.eif --action received --actor "adjuster:4471"
    eif extract       damage.eif --out damage.png
    eif tamper-test   damage.eif --out tampered.eif
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, imaging
from .cab import CaptureAttestation, Device, Location
from .constants import DEFAULT_TILE_SIZE, PERMITTED_TILE_SIZES
from .errors import EIFError
from .file import EIFFile
from .keys import KeyPair, PublicKey
from .verify import summarise


def _cmd_keygen(args: argparse.Namespace) -> int:
    keypair = KeyPair.generate()
    keypair.save(args.out)
    public_path = Path(args.out).with_suffix(".pub.pem")
    keypair.public_key.save(public_path)
    print(f"Private key : {args.out}")
    print(f"Public key  : {public_path}")
    print(f"Key ID      : {keypair.key_id}")
    print()
    print("Keep the private key out of version control. This is a software key,")
    print("suitable for development. Production capture should sign in hardware.")
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    keypair = KeyPair.load(args.key)
    source = Path(args.image)
    data = source.read_bytes() if source.suffix.lower() == ".png" else imaging.encode_png(source)

    location = None
    if args.location:
        try:
            lat, lon = args.location.split(",")
            location = Location(
                latitude=lat.strip(), longitude=lon.strip(), accuracy_m=args.location_accuracy
            )
        except ValueError:
            print("--location must be 'latitude,longitude'", file=sys.stderr)
            return 2

    attestation = CaptureAttestation(
        device=Device(
            make=args.make, model=args.model, os=args.os,
            app_id=args.app_id, app_version=args.app_version,
        ),
        location=location,
        challenge=args.challenge,
        session_id=args.session,
    )
    eif = EIFFile.capture(data, attestation, keypair, tile_size=args.tile_size)
    out = args.out or str(source.with_suffix(".eif"))
    eif.save(out)
    print(f"Sealed  : {out}")
    print(f"Image   : {eif.cab.image_width}x{eif.cab.image_height}, "
          f"{eif.sil.columns}x{eif.sil.rows} tiles of {eif.sil.tile_size}px")
    print(f"Root    : {eif.sil.root.hex()}")
    print(f"Key ID  : {eif.cab.key_id}")
    if args.challenge is None:
        print()
        print("No challenge was bound into this capture. Offline captures cannot be")
        print("distinguished from a photograph of a screen; treat as lower assurance.")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    eif = EIFFile.load(args.file)
    expected = PublicKey.load(args.key) if args.key else None
    report = eif.verify(expected_public_key=expected)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(summarise(report))
        if expected is None:
            print()
            print("No key was pinned with --key. This checks internal consistency only:")
            print("it does not establish who signed the file.")
    return 0 if report["valid"] else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    eif = EIFFile.load(args.file)
    print(f"EIF file      : {args.file}")
    print("Spec version  : 1.0")
    print(f"Capture time  : {eif.cab.capture_time}")
    device = eif.cab.device
    print(f"Device        : {device.make} {device.model} ({device.os})".rstrip())
    print(f"Application   : {device.app_id} {device.app_version}".rstrip())
    if eif.cab.location:
        loc = eif.cab.location
        print(f"Location      : {loc.latitude}, {loc.longitude} "
              f"(+/-{loc.accuracy_m}m, {loc.source})")
    print(f"Challenge     : {eif.cab.challenge or '(none)'}")
    print(f"Session       : {eif.cab.session_id or '(none)'}")
    print(f"Image         : {eif.cab.image_width}x{eif.cab.image_height} "
          f"{eif.cab.image_format}")
    print(f"Tile grid     : {eif.sil.columns}x{eif.sil.rows} @ {eif.sil.tile_size}px "
          f"({len(eif.sil.leaves)} tiles)")
    print(f"Merkle root   : {eif.sil.root.hex()}")
    print(f"Image SHA-256 : {eif.image_hash}")
    print(f"Algorithm     : {eif.seal.algorithm}")
    print(f"Key ID        : {eif.cab.key_id}")
    print(f"Provenance    : {len(eif.provenance.entries)} entries")
    for entry in eif.provenance.entries:
        signed = "signed" if entry.signature else "unsigned"
        print(f"  [{entry.seq}] {entry.timestamp}  {entry.action:<12} "
              f"{entry.actor}  ({signed})")
    return 0


def _cmd_append(args: argparse.Namespace) -> int:
    eif = EIFFile.load(args.file)
    keypair = KeyPair.load(args.key) if args.key else None
    detail = json.loads(args.detail) if args.detail else None
    entry = eif.provenance.append(
        action=args.action, actor=args.actor, detail=detail, keypair=keypair
    )
    eif.save(args.out or args.file)
    print(f"Appended entry {entry.seq}: {entry.action} by {entry.actor}")
    print(f"Entry hash : {entry.entry_hash}")
    if keypair is None:
        print("Entry is unsigned; the chain records it but does not attribute it.")
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    eif = EIFFile.load(args.file)
    eif.export_image(args.out)
    print(f"Wrote {args.out}")
    return 0


def _cmd_tamper_test(args: argparse.Namespace) -> int:
    """Alter a region of the embedded image and show that EIF localises it."""
    import io

    from PIL import Image

    eif = EIFFile.load(args.file)
    with Image.open(io.BytesIO(eif.image_data)) as img:
        edited = img.convert("RGBA")
        x0 = min(args.x, edited.width - 1)
        y0 = min(args.y, edited.height - 1)
        x1 = min(x0 + args.width, edited.width)
        y1 = min(y0 + args.height, edited.height)
        for y in range(y0, y1):
            for x in range(x0, x1):
                edited.putpixel((x, y), (255, 0, 0, 255))
        buffer = io.BytesIO()
        edited.save(buffer, format="PNG", optimize=False)
        eif.image_data = buffer.getvalue()

    out = args.out or str(Path(args.file).with_suffix(".tampered.eif"))
    eif.save(out)
    print(f"Wrote tampered file: {out}")
    print(f"Altered region: [{x0},{y0}] to [{x1},{y1}]")
    print()
    print(summarise(EIFFile.load(out).verify()))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eif", description="Evidence Integrity Framework reference tool"
    )
    parser.add_argument("--version", action="version", version=f"eif {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="generate a P-256 signing key")
    p.add_argument("--out", default="eif-signing-key.pem")
    p.set_defaults(func=_cmd_keygen)

    p = sub.add_parser("capture", help="seal an image into an EIF file")
    p.add_argument("image")
    p.add_argument("--key", required=True)
    p.add_argument("--out")
    p.add_argument("--tile-size", type=int, default=DEFAULT_TILE_SIZE,
                   choices=PERMITTED_TILE_SIZES)
    p.add_argument("--challenge", help="server-issued nonce to bind into the capture")
    p.add_argument("--session", help="relying-party session identifier")
    p.add_argument("--location", help="'latitude,longitude' in decimal degrees")
    p.add_argument("--location-accuracy", type=int, default=0)
    p.add_argument("--make", default="")
    p.add_argument("--model", default="")
    p.add_argument("--os", default="")
    p.add_argument("--app-id", default="")
    p.add_argument("--app-version", default="")
    p.set_defaults(func=_cmd_capture)

    p = sub.add_parser("verify", help="run the L1-L5 verification protocol")
    p.add_argument("file")
    p.add_argument("--key", help="pin the expected signing public key (PEM)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_verify)

    p = sub.add_parser("inspect", help="print the contents of an EIF file")
    p.add_argument("file")
    p.set_defaults(func=_cmd_inspect)

    p = sub.add_parser("append", help="append a provenance chain entry")
    p.add_argument("file")
    p.add_argument("--action", required=True)
    p.add_argument("--actor", required=True)
    p.add_argument("--detail", help="JSON object of additional detail")
    p.add_argument("--key", help="sign the entry with this private key")
    p.add_argument("--out")
    p.set_defaults(func=_cmd_append)

    p = sub.add_parser("extract", help="write the embedded image to a file")
    p.add_argument("file")
    p.add_argument("--out", required=True)
    p.set_defaults(func=_cmd_extract)

    p = sub.add_parser("tamper-test", help="alter a region and localise the change")
    p.add_argument("file")
    p.add_argument("--x", type=int, default=0)
    p.add_argument("--y", type=int, default=0)
    p.add_argument("--width", type=int, default=100)
    p.add_argument("--height", type=int, default=100)
    p.add_argument("--out")
    p.set_defaults(func=_cmd_tamper_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except EIFError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
