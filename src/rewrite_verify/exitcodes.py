"""Process exit codes. Only PASS means the rewrite was verified (DESIGN.md §2)."""

from __future__ import annotations

from enum import IntEnum


class Exit(IntEnum):
    PASS = 0
    VIOLATION = 1
    USAGE = 2
    BAD_INPUT = 3
    UNCLASSIFIABLE = 4


class BadInput(Exception):
    """A repository, commit-map or filter could not be read or is malformed (exit 3)."""


class Unclassifiable(Exception):
    """The verifier met something it has no rule for (exit 4). Never downgraded to a pass."""
