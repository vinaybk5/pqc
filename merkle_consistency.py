"""Append-only Merkle consistency proofs for signed collection snapshots.

This log uses RFC-6962-style largest-power-of-two tree splits and has its own
domain, so it does not change the project's existing file inclusion proofs.
"""

import hashlib


EMPTY_ROOT = hashlib.sha256(b"\x02QCS-SNAPSHOT-LOG-EMPTY-v1\x00").digest()


def leaf_hash(record: bytes) -> bytes:
    return hashlib.sha256(b"\x00QCS-SNAPSHOT-LOG-LEAF-v1\x00" + record).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle log node children must be SHA-256 hashes.")
    return hashlib.sha256(b"\x01QCS-SNAPSHOT-LOG-NODE-v1\x00" + left + right).digest()


def _split_point(size: int) -> int:
    if type(size) is not int or size < 2:
        raise ValueError("A Merkle split requires at least two leaves.")
    return 1 << ((size - 1).bit_length() - 1)


def root(records: list[bytes]) -> bytes:
    if not isinstance(records, list) or any(not isinstance(record, bytes) for record in records):
        raise TypeError("Merkle log records must be a list of bytes.")
    if not records:
        return EMPTY_ROOT
    if len(records) == 1:
        return leaf_hash(records[0])
    split = _split_point(len(records))
    return node_hash(root(records[:split]), root(records[split:]))


def _subproof(old_size: int, records: list[bytes], complete: bool) -> list[bytes]:
    new_size = len(records)
    if old_size == new_size:
        return [] if complete else [root(records)]
    split = _split_point(new_size)
    if old_size <= split:
        return _subproof(old_size, records[:split], complete) + [root(records[split:])]
    return _subproof(old_size - split, records[split:], False) + [root(records[:split])]


def consistency_proof(records: list[bytes], old_size: int, new_size: int | None = None) -> list[bytes]:
    """Return a compact proof that prefix ``old_size`` is in ``new_size``."""
    if not isinstance(records, list) or any(not isinstance(record, bytes) for record in records):
        raise TypeError("Merkle log records must be a list of bytes.")
    if new_size is None:
        new_size = len(records)
    if (type(old_size) is not int or type(new_size) is not int or
            old_size < 1 or new_size < old_size or new_size > len(records)):
        raise ValueError("Invalid Merkle consistency proof sizes.")
    if old_size == new_size:
        return []
    return _subproof(old_size, records[:new_size], True)


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes,
                       proof: list[bytes]) -> bool:
    """Verify that a smaller append-only tree is a prefix of a larger tree."""
    if (type(old_size) is not int or type(new_size) is not int or old_size < 1 or
            new_size < old_size or not isinstance(old_root, bytes) or
            not isinstance(new_root, bytes) or len(old_root) != 32 or len(new_root) != 32 or
            not isinstance(proof, list) or any(not isinstance(item, bytes) or len(item) != 32
                                               for item in proof)):
        return False
    if old_size == new_size:
        return not proof and old_root == new_root
    if not proof:
        return False

    first = old_size - 1
    second = new_size - 1
    while first & 1:
        first >>= 1
        second >>= 1

    if first == 0:
        old_hash = new_hash = old_root
        proof_index = 0
    else:
        old_hash = new_hash = proof[0]
        proof_index = 1

    for item in proof[proof_index:]:
        if second == 0:
            return False
        if (first & 1) or first == second:
            old_hash = node_hash(item, old_hash)
            new_hash = node_hash(item, new_hash)
            while first != 0 and not (first & 1):
                first >>= 1
                second >>= 1
        else:
            new_hash = node_hash(new_hash, item)
        first >>= 1
        second >>= 1

    return old_hash == old_root and new_hash == new_root and second == 0


class MerkleAccumulator:
    """Append records and retain only O(log n) hashes for workload studies."""

    def __init__(self):
        self.size = 0
        self._frontier: dict[int, bytes] = {}

    def append(self, record: bytes) -> None:
        if not isinstance(record, bytes):
            raise TypeError("Merkle log records must be bytes.")
        node = leaf_hash(record)
        level = 0
        old_size = self.size
        while old_size & (1 << level):
            node = node_hash(self._frontier.pop(level), node)
            level += 1
        self._frontier[level] = node
        self.size += 1

    def root(self) -> bytes:
        if not self.size:
            return EMPTY_ROOT
        right = None
        for level in sorted(self._frontier):
            right = self._frontier[level] if right is None else node_hash(self._frontier[level], right)
        return right
