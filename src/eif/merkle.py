"""Per-tile Merkle tree — the Structural Integrity Layer.

The image is divided into a grid of fixed-size tiles in raster order. Each
tile becomes a Merkle leaf. The tree root is covered by the file's signature,
which means a verifier can do two things a whole-image hash cannot:

1. Detect that the image changed, and
2. Identify *which tiles* changed, by recomputing leaves and walking the tree.

The construction follows RFC 6962 Section 2.1: leaves are hashed with a
0x00 prefix and internal nodes with a 0x01 prefix. The domain separation
matters. Without it, an attacker can present an internal node as if it were
a leaf, and a tree of n leaves can be confused with a tree of fewer leaves.
Odd levels are handled by promoting the unpaired node unchanged rather than
duplicating it, which is the other half of the same defence.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .constants import MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX


def hash_leaf(index: int, data: bytes) -> bytes:
    """Hash one tile into a Merkle leaf.

    The tile's raster index is bound into the leaf so that two visually
    identical tiles in different positions produce different leaves, and so
    that swapping two tiles is detected.
    """
    return hashlib.sha256(
        MERKLE_LEAF_PREFIX + index.to_bytes(4, "big") + data
    ).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Hash two child digests into an internal node."""
    return hashlib.sha256(MERKLE_NODE_PREFIX + left + right).digest()


@dataclass(frozen=True)
class InclusionProof:
    """A proof that a given leaf sits at a given index in a tree of n leaves."""

    index: int
    leaf_count: int
    path: tuple[bytes, ...]

    def compute_root(self, leaf: bytes) -> bytes:
        """Recompute the tree root from ``leaf`` and this proof's path."""
        node = leaf
        index = self.index
        remaining = self.leaf_count
        position = 0
        while remaining > 1:
            if index % 2 == 1:
                node = hash_node(self.path[position], node)
                position += 1
            elif index + 1 < remaining:
                node = hash_node(node, self.path[position])
                position += 1
            # If index is even and is the last node at this level it is
            # promoted unchanged and consumes no path element.
            index //= 2
            remaining = (remaining + 1) // 2
        return node


class MerkleTree:
    """An immutable Merkle tree over an ordered sequence of leaf digests."""

    __slots__ = ("_levels",)

    def __init__(self, leaves: Sequence[bytes]) -> None:
        if not leaves:
            raise ValueError("a Merkle tree requires at least one leaf")
        for leaf in leaves:
            if len(leaf) != 32:
                raise ValueError("every leaf must be a 32-byte SHA-256 digest")
        levels: list[list[bytes]] = [list(leaves)]
        while len(levels[-1]) > 1:
            current = levels[-1]
            nxt: list[bytes] = []
            for i in range(0, len(current) - 1, 2):
                nxt.append(hash_node(current[i], current[i + 1]))
            if len(current) % 2 == 1:
                nxt.append(current[-1])  # promote, do not duplicate
            levels.append(nxt)
        self._levels = tuple(tuple(level) for level in levels)

    @classmethod
    def from_tiles(cls, tiles: Iterable[bytes]) -> MerkleTree:
        """Build a tree directly from raw tile byte strings."""
        return cls([hash_leaf(i, tile) for i, tile in enumerate(tiles)])

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    @property
    def leaves(self) -> tuple[bytes, ...]:
        return self._levels[0]

    @property
    def leaf_count(self) -> int:
        return len(self._levels[0])

    def inclusion_proof(self, index: int) -> InclusionProof:
        """Produce an inclusion proof for the leaf at ``index``."""
        if not 0 <= index < self.leaf_count:
            raise IndexError(f"leaf index {index} out of range")
        path: list[bytes] = []
        position = index
        for level in self._levels[:-1]:
            if position % 2 == 1:
                path.append(level[position - 1])
            elif position + 1 < len(level):
                path.append(level[position + 1])
            position //= 2
        return InclusionProof(index=index, leaf_count=self.leaf_count, path=tuple(path))

    def diff(self, other: MerkleTree) -> tuple[int, ...]:
        """Return the indices of leaves that differ between two trees.

        This is the tamper-localisation primitive. Comparing the tree rebuilt
        from a suspect image against the tree sealed at capture yields the
        exact tile positions that were altered.
        """
        mine, theirs = self.leaves, other.leaves
        limit = min(len(mine), len(theirs))
        changed = [i for i in range(limit) if mine[i] != theirs[i]]
        changed.extend(range(limit, max(len(mine), len(theirs))))
        return tuple(changed)
