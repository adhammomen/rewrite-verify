from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from rewrite_verify.cli import main
from rewrite_verify.exitcodes import Exit


def args(root: Path, entry: dict[str, Any]) -> list[str]:
    return [
        str(root / entry["pre"]),
        str(root / entry["post"]),
        "--commit-map",
        str(root / entry["commit_map"]),
        "--filter",
        str(root / entry["filter"]),
    ]


def test_usage_error_is_2() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["only-one-arg"])
    assert exc.value.code == Exit.USAGE


def test_bad_commit_map_is_3(fixtures_root: Path, manifest: dict[str, Any], tmp_path: Path) -> None:
    bad = tmp_path / "commit-map"
    bad.write_text("not a commit map\n")
    a = args(fixtures_root, manifest["honest"])
    a[3] = str(bad)
    assert main(a) == Exit.BAD_INPUT


def test_bad_filter_is_3(fixtures_root: Path, manifest: dict[str, Any], tmp_path: Path) -> None:
    bad = tmp_path / "f.toml"
    bad.write_text("remove_paths = [\n")
    a = args(fixtures_root, manifest["honest"])
    a[5] = str(bad)
    assert main(a) == Exit.BAD_INPUT
