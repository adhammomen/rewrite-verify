"""Strict reader for git filter-repo's ``commit-map`` (format: DESIGN.md §1.1)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from rewrite_verify.exitcodes import BadInput

_HEX = re.compile(r"[0-9a-f]+")
_HASH_WIDTHS = (40, 64)  # SHA-1, SHA-256


@dataclass(frozen=True)
class CommitMap:
    """``old → new`` for every commit filter-repo saw. ``new is None`` means pruned."""

    mapping: dict[str, str | None]
    width: int

    def image(self, old: str) -> str | None:
        """The mapped commit, or None if pruned. Raises KeyError if ``old`` is not listed."""
        return self.mapping[old]

    def images(self) -> set[str]:
        return {new for new in self.mapping.values() if new is not None}


def parse_commit_map(text: str, *, source: str = "commit-map") -> CommitMap:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise BadInput(f"{source}: empty file (expected an 'old new' header)")
    if lines[0].split() != ["old", "new"]:
        raise BadInput(f"{source}:1: expected header 'old new', got {lines[0]!r}")

    mapping: dict[str, str | None] = {}
    seen_new: dict[str, str] = {}
    width = 0
    for lineno, line in enumerate(lines[1:], start=2):
        parts = line.split(" ")
        if len(parts) != 2 or not all(_HEX.fullmatch(p) for p in parts):
            raise BadInput(f"{source}:{lineno}: expected two lowercase hex hashes, got {line!r}")
        old, new = parts
        if len(old) not in _HASH_WIDTHS or len(new) != len(old):
            raise BadInput(f"{source}:{lineno}: hash width {len(old)}/{len(new)} is not 40 or 64")
        if width == 0:
            width = len(old)
        elif len(old) != width:
            raise BadInput(f"{source}:{lineno}: mixed hash widths ({width} and {len(old)})")
        if old in mapping:
            raise BadInput(f"{source}:{lineno}: {old} is listed twice")
        pruned = new == "0" * width
        if not pruned:
            if new in seen_new:
                raise BadInput(
                    f"{source}:{lineno}: {old} and {seen_new[new]} both map to {new}; "
                    "a rewrite that merges two commits into one is not a filter"
                )
            seen_new[new] = old
        mapping[old] = None if pruned else new
    return CommitMap(mapping=mapping, width=width)


def read_commit_map(path: Path) -> CommitMap:
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise BadInput(f"{path}: cannot read commit-map: {exc}") from exc
    return parse_commit_map(text, source=str(path))
