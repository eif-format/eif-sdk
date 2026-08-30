"""Selective disclosure: prove one region without revealing the whole image.

    python examples/05_selective_disclosure.py

A reinsurer needs to confirm that a specific region of a damage photograph is
the one that was sealed at capture, but the rest of the image contains a number
plate, a face, and a house front that they have no business seeing.

Because the seal covers a Merkle tree rather than a flat hash, a single tile
can be proved to belong to the sealed image using an inclusion proof of
log2(n) hashes. The rest of the image is never disclosed and cannot be
reconstructed from the proof.
"""

from eif import CaptureAttestation, Device, EIFFile, KeyPair, MerkleTree, imaging
from eif.merkle import hash_leaf

from _support import synthetic_png, workdir


def main() -> None:
    out = workdir("05_disclosure")
    keypair = KeyPair.generate()

    sealed = EIFFile.capture(
        synthetic_png(640, 480),
        CaptureAttestation(device=Device(app_id="com.example.claims")),
        keypair,
    )
    sealed.save(out / "full.eif")

    tree = MerkleTree(list(sealed.sil.leaves))
    decoded = imaging.decode(sealed.image_data)
    tiles = imaging.tiles(decoded, sealed.sil.tile_size)

    disclosed = 34  # one tile: the region of interest
    proof = tree.inclusion_proof(disclosed)
    x0, y0, x1, y1 = imaging.tile_bounds(
        disclosed, decoded.width, decoded.height, sealed.sil.tile_size
    )

    print(f"Image      : {decoded.width}x{decoded.height}, {len(tiles)} tiles")
    print(f"Disclosing : tile {disclosed}, pixels [{x0},{y0}]-[{x1},{y1}]")
    print(f"Proof size : {len(proof.path)} hashes "
          f"({len(proof.path) * 32} bytes) for a tree of {proof.leaf_count} leaves")
    print()

    # The verifier receives: the tile bytes, the proof path, the sealed root,
    # the seal signature and the CAB. Not the other 79 tiles.
    leaf = hash_leaf(disclosed, tiles[disclosed])
    recomputed = proof.compute_root(leaf)

    print(f"Recomputed root : {recomputed.hex()}")
    print(f"Sealed root     : {sealed.sil.root.hex()}")
    print(f"Match           : {recomputed == sealed.sil.root}")
    print()

    # A substituted tile does not verify against the same proof.
    forged = hash_leaf(disclosed, b"\x00" * len(tiles[disclosed]))
    print(f"Substituted tile verifies: {proof.compute_root(forged) == sealed.sil.root}")
    print()
    print("The verifier learns that this tile belongs to the sealed image and")
    print("learns nothing about the other tiles. The proof path contains sibling")
    print("hashes, not pixels, and SHA-256 is not invertible.")
    print()
    print("Note the boundary of this claim: it proves tile membership. It does")
    print("not prove that the redacted regions are innocuous, and a relying")
    print("party accepting partial disclosure is accepting that trade.")


if __name__ == "__main__":
    main()
