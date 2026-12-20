from __future__ import annotations

from fenriir._models import Dir, File, Options
from fenriir._native import Builder

__all__ = ["Builder", "Dir", "File", "Node", "Options"]

Node = File | Dir


def _check_tree(root: Dir) -> None:
    if not isinstance(root, Dir):
        raise TypeError("expected Dir")
    pending = [(root, 0)]
    while pending:
        node, depth = pending.pop()
        if depth > 256:
            raise ValueError("cyclic or excessively deep archive")
        pending.extend(
            (child, depth + 1) for child in node.children if isinstance(child, Dir)
        )
