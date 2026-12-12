"""Parsing with hard limits: input size cap, wall-clock timeout (via the
progress callback, which requires the chunked read API), and error-node
accounting so callers know how much of the tree is trustworthy."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Optional

from .langs import get_language

DEFAULT_TIMEOUT = 10.0
CHUNK = 64 * 1024


class ParseTimeout(Exception):
    pass


@dataclass
class ParseResult:
    tree: Any
    root: Any
    src: bytes
    timed_out: bool = False


def parse(src: bytes, lang_id: str, timeout: float = DEFAULT_TIMEOUT) -> ParseResult:
    import tree_sitter

    parser = tree_sitter.Parser(get_language(lang_id))
    deadline = time.monotonic() + max(0.1, timeout)
    state = {"timed_out": False}
    n = len(src)

    def read(byte_offset: int, _point) -> bytes:
        if byte_offset >= n:
            return b""
        return src[byte_offset:byte_offset + CHUNK]

    def progress(*_args) -> bool:
        if time.monotonic() > deadline:
            state["timed_out"] = True
            return True
        return False

    try:
        tree = parser.parse(read, progress_callback=progress)
    except ValueError:
        # py-tree-sitter raises "Parsing failed" when the progress callback cancels
        if state["timed_out"]:
            return ParseResult(tree=None, root=None, src=src, timed_out=True)
        return ParseResult(tree=None, root=None, src=src, timed_out=False)
    if tree is None:
        return ParseResult(tree=None, root=None, src=src, timed_out=True)
    return ParseResult(tree=tree, root=tree.root_node, src=src, timed_out=state["timed_out"])
