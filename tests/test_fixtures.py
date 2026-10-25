"""The fixtures are the measuring instrument: prove each one says what it claims to."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from fixtures.make_fixtures import SCENARIOS, generate

M = dict[str, dict[str, Any]]


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def post(root: Path, manifest: M, name: str) -> Path:
    return root / str(manifest[name]["post"])


def test_every_scenario_is_generated(manifest: M) -> None:
    assert list(manifest) == [s.name for s in SCENARIOS]
    assert len(SCENARIOS) == 9  # one honest, eight dishonest
    for name, entry in manifest.items():
        assert (entry["expect"]["exit"] == 0) == (name == "honest")
        if entry["expect"]["first_bad"]:
            assert len(entry["first_bad_hash"]) == 40


def test_generation_is_deterministic(fixtures_root: Path, tmp_path: Path) -> None:
    again = tmp_path / "again"
    generate(again)
    for name in [s.name for s in SCENARIOS]:
        a = (fixtures_root / name / "commit-map").read_text()
        b = (again / name / "commit-map").read_text()
        assert a == b, name
        assert git(fixtures_root / name / "post", "for-each-ref") == git(
            again / name / "post", "for-each-ref"
        ), name


def test_honest_rewrite_did_the_declared_things(fixtures_root: Path, manifest: M) -> None:
    p = post(fixtures_root, manifest, "honest")
    log = git(p, "log", "--all", "--format=%B")
    assert "Co-Authored-By" not in log
    assert "hunter2" not in git(p, "log", "--all", "-p")
    assert "secrets/" not in git(p, "log", "--all", "--name-only", "--format=")
    pre_count = git(fixtures_root / "pre", "rev-list", "--all", "--count")
    assert (int(pre_count), int(git(p, "rev-list", "--all", "--count"))) == (7, 6)


@pytest.mark.parametrize(
    ("name", "command", "needle", "present"),
    [
        ("extra-path-removed", ["ls-tree", "-r", "--name-only", "main"], "docs/notes.md", False),
        ("message-edited", ["log", "--all", "--format=%s"], "Fix typos in greeting", True),
        ("author-changed-no-map", ["log", "--all", "--format=%an"], "Robert Example", True),
        ("blob-replaced-no-rule", ["show", "main:README.md"], "maintainer: REDACTED", True),
        ("injected-commit", ["log", "-1", "--format=%s", "main"], "Innocuous cleanup", True),
    ],
)
def test_dishonest_change_is_present(
    fixtures_root: Path, manifest: M, name: str, command: list[str], needle: str, present: bool
) -> None:
    out = git(post(fixtures_root, manifest, name), *command)
    assert (needle in out) == present
    honest = git(post(fixtures_root, manifest, "honest"), *command)
    assert (needle in honest) != present  # the honest rewrite does not have it


def test_date_changed_by_sixty_seconds(fixtures_root: Path, manifest: M) -> None:
    fmt = ["log", "--all", "--format=%at %s", "--grep=^Expand notes"]
    bad = git(post(fixtures_root, manifest, "date-changed"), *fmt).split()[0]
    good = git(post(fixtures_root, manifest, "honest"), *fmt).split()[0]
    assert int(bad) - int(good) == 60


def test_parent_dropped_from_merge(fixtures_root: Path, manifest: M) -> None:
    fmt = ["log", "--all", "--format=%P", "--grep=^Merge feature"]
    assert len(git(post(fixtures_root, manifest, "parent-dropped"), *fmt).split()) == 1
    assert len(git(post(fixtures_root, manifest, "honest"), *fmt).split()) == 2


def test_tag_left_on_preimage(fixtures_root: Path, manifest: M) -> None:
    tag = git(post(fixtures_root, manifest, "tag-unmapped"), "rev-parse", "refs/tags/v0.1")
    assert tag == git(fixtures_root / "pre", "rev-parse", "refs/tags/v0.1")
