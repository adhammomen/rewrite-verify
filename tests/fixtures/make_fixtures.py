"""Generate the synthetic red/green fixture repositories.

Everything here is synthetic: fixed identities (``example.invalid``), fixed dates, fixed content.
Git runs with no global or system config, so the object ids are the same on every machine.

One base repository (PRE) is rewritten by real ``git filter-repo`` runs:

- ``honest``: does exactly what ``filter.toml`` declares. Must PASS.
- eight dishonest rewrites, each one undeclared change away from honest. Each must FAIL naming
  ``expect.first_bad`` (the pre commit, by subject) — or, for ref and injection cases, the ref.

Usage: ``python tests/fixtures/make_fixtures.py OUT_DIR`` (writes OUT_DIR/manifest.json).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

AUTHORS = {
    "alice": ("Alice Example", "alice@example.invalid"),
    "bob": ("Bob Example", "bob@example.invalid"),
}
TRAILER = "Co-Authored-By: Helper Bot <bot@example.invalid>"
EPOCH = 1_700_000_000  # 2023-11-14T22:13:20Z; commit n is EPOCH + n hours

FILTER_TOML = """\
# The declaration every fixture is checked against. Only `honest` does exactly this.
remove_paths = ["secrets/"]
replace_text = ["hunter2==>REDACTED"]
strip_message_lines = '^Co-Authored-By: .*$'

[options]
prune_empty = "auto"
"""

# filter-repo --message-callback body implementing strip_message_lines as DESIGN.md §3.3 defines.
STRIP_CALLBACK = r"""
import re
lines = message.split(b"\n")
kept = [l for l in lines if not re.fullmatch(rb"^Co-Authored-By: .*$", l)]
if len(kept) != len(lines):
    message = b"\n".join(kept).rstrip(b"\n") + b"\n"
EDIT_EXTRA
return message
"""


@dataclass(frozen=True)
class Expect:
    exit: int
    kind: str | None = None
    first_bad: str | None = None  # subject of the first violating pre commit
    ref: str | None = None  # for ref / injection violations


@dataclass
class Scenario:
    name: str
    expect: Expect
    extra_args: list[str] = field(default_factory=list)
    extra_rules: list[str] = field(default_factory=list)
    message_edit: str = ""
    commit_callback: str | None = None
    mailmap: str | None = None
    post_step: Callable[[Path, Path, dict[str, str]], None] | None = None


def git_env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        HOME=str(home),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        LC_ALL="C",
        TZ="UTC",
        # Fallback identity for reflog entries written by porcelain (checkout -b, tag). Without it
        # git derives one from the host name, which reads the machine's name and addresses.
        # Commits and tags override it with their own fixed identities.
        GIT_AUTHOR_NAME="Fixture Builder",
        GIT_AUTHOR_EMAIL="builder@example.invalid",
        GIT_COMMITTER_NAME="Fixture Builder",
        GIT_COMMITTER_EMAIL="builder@example.invalid",
    )
    return env


def git(repo: Path, *args: str, env: dict[str, str], stdin: bytes | None = None) -> str:
    out = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=stdin,
        env=env,
        check=True,
        capture_output=True,
    )
    return out.stdout.decode("utf-8").strip()


def _commit(
    repo: Path, n: int, who: str, subject: str, env: dict[str, str], *, trailer: bool = False
) -> None:
    name, email = AUTHORS[who]
    date = f"@{EPOCH + n * 3600} +0000"
    cenv = dict(
        env,
        GIT_AUTHOR_NAME=name,
        GIT_AUTHOR_EMAIL=email,
        GIT_AUTHOR_DATE=date,
        GIT_COMMITTER_NAME=name,
        GIT_COMMITTER_EMAIL=email,
        GIT_COMMITTER_DATE=date,
    )
    msg = subject + "\n\nLonger description of the change.\n"
    if trailer:
        msg += f"\n{TRAILER}\n"
    git(repo, "add", "-A", env=cenv)
    git(repo, "commit", "-q", "--allow-empty-message", "-F", "-", env=cenv, stdin=msg.encode())


def _write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def build_base(pre: Path, env: dict[str, str]) -> None:
    """The pre-rewrite repository: two authors, a branch and merge, trailers, both tag kinds."""
    pre.mkdir(parents=True)
    git(pre, "init", "-q", "-b", "main", env=env)
    _write(pre, "README.md", "# demo\n\nmaintainer: alice\n")
    _write(pre, "src/app.py", "print('hello')\n")
    _write(pre, "docs/notes.md", "notes v1\n")
    _write(pre, "config.ini", "[db]\npassword = hunter2\n")
    _write(pre, "secrets/key.pem", "-----BEGIN FAKE KEY-----\nAAAA\n")
    _commit(pre, 1, "alice", "Initial layout", env)

    _write(pre, "src/app.py", "print('hello, world')\n")
    _commit(pre, 2, "bob", "Fix typo in greeting", env, trailer=True)
    git(pre, "tag", "v0.1", env=env)  # lightweight

    git(pre, "checkout", "-q", "-b", "feature", env=env)
    _write(pre, "src/feature.py", "FEATURE = True\n")
    _commit(pre, 3, "bob", "Add feature flag", env, trailer=True)

    git(pre, "checkout", "-q", "main", env=env)
    _write(pre, "docs/notes.md", "notes v2\n")
    _commit(pre, 4, "alice", "Expand notes", env)

    name, email = AUTHORS["alice"]
    date = f"@{EPOCH + 5 * 3600} +0000"
    menv = dict(
        env,
        GIT_AUTHOR_NAME=name,
        GIT_AUTHOR_EMAIL=email,
        GIT_AUTHOR_DATE=date,
        GIT_COMMITTER_NAME=name,
        GIT_COMMITTER_EMAIL=email,
        GIT_COMMITTER_DATE=date,
    )
    git(pre, "merge", "-q", "--no-ff", "-m", "Merge feature", "feature", env=menv)
    git(pre, "tag", "-a", "-m", "Release 0.2", "v0.2", env=menv)  # annotated

    _write(pre, "secrets/key.pem", "-----BEGIN FAKE KEY-----\nBBBB\n")
    _commit(pre, 6, "alice", "Rotate key", env)  # touches only secrets/: pruned under auto

    _write(pre, "config.ini", "[db]\npassword = hunter2\nport = 5432\n")
    _commit(pre, 7, "bob", "Add database port", env, trailer=True)


def _filter_repo() -> str:
    # The copy the dev extra pins, beside this interpreter, comes first. One found on PATH may
    # belong to another Python and rely on its user site, which the fixtures' own HOME hides.
    sibling = Path(sys.executable).parent / "git-filter-repo"
    if sibling.exists():
        return str(sibling)
    found = shutil.which("git-filter-repo")
    if found:
        return found
    raise SystemExit("git-filter-repo not found; install the dev extra: pip install -e '.[dev]'")


def run_scenario(root: Path, pre: Path, sc: Scenario, env: dict[str, str]) -> dict[str, object]:
    d = root / sc.name
    d.mkdir()
    post = d / "post"
    subprocess.run(
        ["git", "clone", "-q", "--no-local", str(pre), str(post)],
        env=env,
        check=True,
        capture_output=True,
    )
    rules = d / "replace-text.txt"
    rules.write_text("\n".join(["hunter2==>REDACTED", *sc.extra_rules]) + "\n", encoding="utf-8")
    callback = STRIP_CALLBACK.replace("EDIT_EXTRA", sc.message_edit)
    cmd = [
        _filter_repo(),
        "--quiet",
        "--invert-paths",
        "--path",
        "secrets/",
        *sc.extra_args,
        "--replace-text",
        str(rules),
        "--message-callback",
        callback,
    ]
    if sc.commit_callback:
        cmd += ["--commit-callback", sc.commit_callback]
    if sc.mailmap:
        mm = d / "mailmap"
        mm.write_text(sc.mailmap, encoding="utf-8")
        cmd += ["--mailmap", str(mm)]
    subprocess.run(cmd, cwd=post, env=env, check=True, capture_output=True)
    commit_map = d / "commit-map"
    shutil.copyfile(post / ".git" / "filter-repo" / "commit-map", commit_map)
    subjects = {
        line.split(" ", 1)[1]: line.split(" ", 1)[0]
        for line in git(pre, "log", "--all", "--format=%H %s", env=env).splitlines()
    }
    if sc.post_step:
        sc.post_step(pre, post, env)
    return {
        "name": sc.name,
        "pre": "pre",
        "post": f"{sc.name}/post",
        "commit_map": f"{sc.name}/commit-map",
        "filter": "filter.toml",
        "expect": asdict(sc.expect),
        "first_bad_hash": subjects.get(sc.expect.first_bad or "", ""),
    }


def _inject_commit(pre: Path, post: Path, env: dict[str, str]) -> None:
    _write(post, "src/backdoor.py", "EVIL = True\n")
    _commit(post, 99, "alice", "Innocuous cleanup", env)


def _tag_left_on_preimage(pre: Path, post: Path, env: dict[str, str]) -> None:
    # A stale clone re-pushes its tag: v0.1 goes back to the pre-rewrite commit.
    git(post, "fetch", "-q", "--no-tags", str(pre), "+refs/tags/v0.1:refs/tags/v0.1", env=env)


SCENARIOS: list[Scenario] = [
    Scenario("honest", Expect(exit=0)),
    Scenario(
        "extra-path-removed",
        Expect(exit=1, kind="removed-undeclared", first_bad="Initial layout"),
        extra_args=["--path", "docs/notes.md"],
    ),
    Scenario(
        "message-edited",
        Expect(exit=1, kind="message-edited", first_bad="Fix typo in greeting"),
        message_edit='message = message.replace(b"Fix typo", b"Fix typos")',
    ),
    Scenario(
        "date-changed",
        Expect(exit=1, kind="author-date-changed", first_bad="Expand notes"),
        commit_callback=(
            'if commit.message.startswith(b"Expand notes"):\n'
            '    ts, tz = commit.author_date.split(b" ")\n'
            '    commit.author_date = str(int(ts) + 60).encode() + b" " + tz\n'
        ),
    ),
    Scenario(
        "author-changed-no-map",
        Expect(exit=1, kind="author-changed", first_bad="Fix typo in greeting"),
        mailmap="Robert Example <bob@example.invalid> Bob Example <bob@example.invalid>\n",
    ),
    Scenario(
        "parent-dropped",
        Expect(exit=1, kind="parent-dropped", first_bad="Merge feature"),
        commit_callback="if len(commit.parents) > 1:\n    commit.parents = commit.parents[:1]\n",
    ),
    Scenario(
        "injected-commit",
        Expect(exit=1, kind="injected-commit", ref="refs/heads/main"),
        post_step=_inject_commit,
    ),
    Scenario(
        "tag-unmapped",
        Expect(exit=1, kind="ref-unmapped", ref="refs/tags/v0.1"),
        post_step=_tag_left_on_preimage,
    ),
    Scenario(
        "blob-replaced-no-rule",
        Expect(exit=1, kind="blob-changed-undeclared", first_bad="Initial layout"),
        extra_rules=["alice==>REDACTED"],
    ),
]


def generate(out: Path) -> Path:
    """Build every fixture under ``out`` (must not exist). Returns the manifest path."""
    out.mkdir(parents=True)
    home = out / ".home"
    home.mkdir()
    env = git_env(home)
    pre = out / "pre"
    build_base(pre, env)
    (out / "filter.toml").write_text(FILTER_TOML, encoding="utf-8")
    entries = [run_scenario(out, pre, sc, env) for sc in SCENARIOS]
    manifest = out / "manifest.json"
    manifest.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: make_fixtures.py OUT_DIR")
    print(generate(Path(sys.argv[1])))
