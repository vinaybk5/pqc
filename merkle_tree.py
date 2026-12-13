"""Binary SHA-256 Merkle tree with domain-separated leaves and nodes."""
import hashlib


def leaf_hash(record: bytes) -> bytes:
    return hashlib.sha256(b"\x00QCS-LEAF-v1\x00" + record).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01QCS-NODE-v1\x00" + left + right).digest()


def build(records: list[bytes]) -> tuple[bytes, list[list[tuple[str, str]]]]:
    if not isinstance(records, list) or any(not isinstance(record, bytes) for record in records):
        raise TypeError("Merkle tree records must be a list of bytes.")
    if not records:
        return hashlib.sha256(b"\x02QCS-EMPTY-v1").digest(), []
    layers = [[leaf_hash(x) for x in records]]
    while len(layers[-1]) > 1:
        level = layers[-1]
        next_level = []
        for i in range(0, len(level), 2):
            right = level[i + 1] if i + 1 < len(level) else level[i]
            next_level.append(node_hash(level[i], right))
        layers.append(next_level)
    proofs = []
    for leaf_index in range(len(records)):
        index = leaf_index
        proof: list[tuple[str, str]] = []
        for level in layers[:-1]:
            sibling_index = index ^ 1
            sibling = level[sibling_index] if sibling_index < len(level) else level[index]
            proof.append(("left" if sibling_index < index else "right", sibling.hex()))
            index //= 2
        proofs.append(proof)
    return layers[-1][0], proofs


def build_proofs_for_indices(records: list[bytes], indices: list[int]) -> tuple[bytes, dict[int, list[tuple[str, str]]]]:
    """Build one root and only the requested proofs, avoiding O(n log n) proof storage."""
    if (not isinstance(records, list) or any(not isinstance(record, bytes) for record in records) or
            not isinstance(indices, list)):
        raise TypeError("Merkle records and proof indices must be lists; records must be bytes.")
    if not records:
        if indices:
            raise ValueError("Cannot request proofs from an empty tree.")
        return hashlib.sha256(b"\x02QCS-EMPTY-v1").digest(), {}
    if any(type(index) is not int or not 0 <= index < len(records) for index in indices):
        raise ValueError("Merkle proof index is outside the record set.")
    layers = [[leaf_hash(record) for record in records]]
    while len(layers[-1]) > 1:
        level = layers[-1]
        next_level = []
        for i in range(0, len(level), 2):
            right = level[i + 1] if i + 1 < len(level) else level[i]
            next_level.append(node_hash(level[i], right))
        layers.append(next_level)
    proofs = {}
    for leaf_index in set(indices):
        index = leaf_index
        proof = []
        for level in layers[:-1]:
            sibling_index = index ^ 1
            sibling = level[sibling_index] if sibling_index < len(level) else level[index]
            proof.append(("left" if sibling_index < index else "right", sibling.hex()))
            index //= 2
        proofs[leaf_index] = proof
    return layers[-1][0], proofs


def verify(record: bytes, proof: list[tuple[str, str]], root: bytes) -> bool:
    if (not isinstance(record, bytes) or not isinstance(root, bytes) or len(root) != 32 or
            not isinstance(proof, list)):
        return False
    try:
        current = leaf_hash(record)
        for side, sibling_hex in proof:
            sibling = bytes.fromhex(sibling_hex)
            if len(sibling) != 32 or side not in {"left", "right"}:
                return False
            current = node_hash(sibling, current) if side == "left" else node_hash(current, sibling)
        return current == root
    except (ValueError, TypeError):
        return False
