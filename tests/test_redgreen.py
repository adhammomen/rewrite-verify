"""The red/green suite: the honest rewrite passes; each dishonest one fails naming the first bad
commit (or ref) and the exact kind of difference. Then the converse: each dishonest rewrite
passes once its change is declared, so the failure was caused by that change and nothing else.
"""

from __future__ import annotations

import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest

from fixtures.make_fixtures import FILTER_TOML, SCENARIOS
from rewrite_verify.cli import main
from rewrite_verify.commitmap import read_commit_map
from rewrite_verify.engine import Report, verify
from rewrite_verify.exitcodes import Exit
from rewrite_verify.filterspec import parse_filter

M = dict[str, dict[str, Any]]


def run(root: Path, entry: dict[str, Any], extra: str = "", **kw: bool) -> Report:
    flt = parse_filter(tomllib.loads(extra + FILTER_TOML))
    cmap = read_commit_map(root / entry["commit_map"])
    return verify(root / entry["pre"], root / entry["post"], cmap, flt, **kw)


@pytest.mark.parametrize("name", [s.name for s in SCENARIOS])
def test_cli_exit_kind_and_first_bad(
    fixtures_root: Path, manifest: M, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = manifest[name]
    argv = [
        str(fixtures_root / entry["pre"]),
        str(fixtures_root / entry["post"]),
        "--commit-map",
        str(fixtures_root / entry["commit_map"]),
        "--filter",
        str(fixtures_root / entry["filter"]),
    ]
    assert main(argv) == entry["expect"]["exit"]
    out = capsys.readouterr().out
    if entry["expect"]["exit"] == 0:
        assert out.splitlines()[-1] == "PASS: 7 commits checked (1 pruned as empty), 4 refs"
        return
    assert out.startswith(f"VIOLATION {entry['expect']['kind']}\n")

    report = run(fixtures_root, entry)
    first = report.violations[0]
    assert len(report.violations) == 1  # stops at the first
    assert first.kind == entry["expect"]["kind"]
    if entry["expect"]["first_bad"]:
        assert first.pre_commit == entry["first_bad_hash"]
        assert first.subject == entry["expect"]["first_bad"]
        assert f"commit  {entry['first_bad_hash']} -> " in out
    if entry["expect"]["ref"]:
        assert first.ref == entry["expect"]["ref"]


# The declaration that makes each dishonest rewrite honest. Prepended to FILTER_TOML.
DECLARED = {
    "extra-path-removed": 'remove_paths = ["secrets/", "docs/notes.md"]\n',
    "author-changed-no-map": (
        '[[identity]]\nfrom = "Bob Example <bob@example.invalid>"\n'
        'to = "Robert Example <bob@example.invalid>"\n'
    ),
    "blob-replaced-no-rule": 'replace_text = ["hunter2==>REDACTED", "alice==>REDACTED"]\n',
}


@pytest.mark.parametrize("name", sorted(DECLARED))
def test_declaring_the_change_makes_it_pass(fixtures_root: Path, manifest: M, name: str) -> None:
    decl = DECLARED[name]
    # TOML forbids repeating a key, so drop the base line the declaration replaces.
    base_key = decl.split(" ", 1)[0]
    base = "".join(
        ln for ln in FILTER_TOML.splitlines(keepends=True) if not ln.startswith(base_key + " ")
    )
    flt_text = decl + base if not decl.startswith("[[") else base + decl
    report = run_text(fixtures_root, manifest[name], flt_text)
    assert report.ok, report.violations
    assert run(fixtures_root, manifest[name]).violations  # and fails without the declaration


def run_text(root: Path, entry: dict[str, Any], flt_text: str) -> Report:
    flt = parse_filter(tomllib.loads(flt_text))
    return verify(
        root / entry["pre"], root / entry["post"], read_commit_map(root / entry["commit_map"]), flt
    )


def test_declared_but_not_done_is_not_removed(fixtures_root: Path, manifest: M) -> None:
    # The honest rewrite kept docs/notes.md; a filter that says it was removed must fail.
    text = FILTER_TOML.replace('["secrets/"]', '["secrets/", "docs/"]')
    report = run_text(fixtures_root, manifest["honest"], text)
    v = report.violations[0]
    assert (v.kind, v.path, v.subject) == ("not-removed", "docs", "Initial layout")


def test_declared_rule_not_applied_is_a_mismatch(fixtures_root: Path, manifest: M) -> None:
    text = FILTER_TOML.replace('["hunter2==>REDACTED"]', '["hunter2==>REDACTED", "notes==>N"]')
    v = run_text(fixtures_root, manifest["honest"], text).violations[0]
    assert (v.kind, v.path) == ("blob-replacement-mismatch", "docs/notes.md")


def test_pruning_requires_prune_empty_auto(fixtures_root: Path, manifest: M) -> None:
    text = FILTER_TOML.replace('prune_empty = "auto"', 'prune_empty = "never"')
    v = run_text(fixtures_root, manifest["honest"], text).violations[0]
    assert (v.kind, v.subject) == ("pruned-undeclared", "Rotate key")


def test_pruning_a_commit_that_still_changes_something_fails(
    fixtures_root: Path, manifest: M
) -> None:
    # Declaring less removal means "Rotate key" still changes secrets/key.pem: pruning it was wrong.
    text = FILTER_TOML.replace('["secrets/"]', '["secrets/nothing"]')
    report = run_text(fixtures_root, manifest["honest"], text)
    # Initial layout already fails (secrets/ was removed but not declared); ask for everything.
    flt = parse_filter(tomllib.loads(text))
    entry = manifest["honest"]
    full = verify(
        fixtures_root / entry["pre"],
        fixtures_root / entry["post"],
        read_commit_map(fixtures_root / entry["commit_map"]),
        flt,
        stop_at_first=False,
    )
    assert report.violations[0].kind == "removed-undeclared"
    pruned = [v for v in full.violations if v.kind == "pruned-nonempty"]
    assert [(v.subject, v.path) for v in pruned] == [("Rotate key", "secrets/key.pem")]


def test_all_lists_every_violation_with_the_same_exit(
    fixtures_root: Path, manifest: M, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = manifest["author-changed-no-map"]
    full = run(fixtures_root, entry, stop_at_first=False)
    # Bob authored and committed three commits: each is reported for both roles.
    kinds = sorted(v.kind for v in full.violations)
    assert kinds == ["author-changed"] * 3 + ["committer-changed"] * 3
    argv = [
        str(fixtures_root / entry["pre"]),
        str(fixtures_root / entry["post"]),
        "--commit-map",
        str(fixtures_root / entry["commit_map"]),
        "--filter",
        str(fixtures_root / entry["filter"]),
        "--all",
    ]
    assert main(argv) == Exit.VIOLATION
    assert capsys.readouterr().out.count("VIOLATION ") == 6


def test_missing_repository_is_bad_input(fixtures_root: Path, manifest: M, tmp_path: Path) -> None:
    entry = manifest["honest"]
    argv = [
        str(tmp_path),
        str(fixtures_root / entry["post"]),
        "--commit-map",
        str(fixtures_root / entry["commit_map"]),
        "--filter",
        str(fixtures_root / entry["filter"]),
    ]
    assert main(argv) == Exit.BAD_INPUT


def test_commit_map_missing_an_entry_fails(
    fixtures_root: Path, manifest: M, tmp_path: Path
) -> None:
    entry = manifest["honest"]
    lines = (fixtures_root / entry["commit_map"]).read_text().splitlines(keepends=True)
    cut = tmp_path / "commit-map"
    cut.write_text("".join(ln for ln in lines if not ln.startswith(entry_first(fixtures_root))))
    flt = parse_filter(tomllib.loads(FILTER_TOML))
    report = verify(
        fixtures_root / entry["pre"], fixtures_root / entry["post"], read_commit_map(cut), flt
    )
    assert report.violations[0].kind == "commit-map-missing"
    assert report.violations[0].subject == "Initial layout"


def entry_first(root: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(root / "pre"), "rev-list", "--max-parents=0", "main"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
