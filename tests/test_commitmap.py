from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from rewrite_verify.commitmap import parse_commit_map, read_commit_map
from rewrite_verify.exitcodes import BadInput

A, B, C = "a" * 40, "b" * 40, "c" * 40
Z = "0" * 40
HEADER = "old" + " " * 38 + "new" + " " * 38 + "\n"


def test_parses_mapping_and_pruned() -> None:
    cm = parse_commit_map(f"{HEADER}{A} {B}\n{C} {Z}\n")
    assert cm.image(A) == B
    assert cm.image(C) is None
    assert cm.images() == {B}
    assert cm.width == 40


def test_reads_real_filter_repo_output(
    fixtures_root: Path, manifest: dict[str, dict[str, Any]]
) -> None:
    cm = read_commit_map(fixtures_root / manifest["honest"]["commit_map"])
    assert len(cm.mapping) == 7  # every pre commit
    assert sum(v is None for v in cm.mapping.values()) == 1  # "Rotate key" became empty


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        ("", "empty"),
        (f"{A} {B}\n", "header"),
        (f"{HEADER}{A}  {B}\n", "two lowercase hex"),
        (f"{HEADER}{A.upper()} {B}\n", "two lowercase hex"),
        (f"{HEADER}{A} {B} {C}\n", "two lowercase hex"),
        (f"{HEADER}{A[:39]} {B[:39]}\n", "width"),
        (f"{HEADER}{A} {B}\n{'d' * 64} {'e' * 64}\n", "mixed"),
        (f"{HEADER}{A} {B}\n{A} {C}\n", "twice"),
        (f"{HEADER}{A} {B}\n{C} {B}\n", "both map"),
    ],
)
def test_rejects_malformed(text: str, needle: str) -> None:
    with pytest.raises(BadInput, match=needle):
        parse_commit_map(text)


def test_two_pruned_commits_are_not_a_collision() -> None:
    cm = parse_commit_map(f"{HEADER}{A} {Z}\n{B} {Z}\n")
    assert cm.images() == set()
