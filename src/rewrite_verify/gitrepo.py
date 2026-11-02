"""Read-only access to one repository through git plumbing (DESIGN.md §6).

One long-lived ``git cat-file --batch`` process per repository serves every object read. Replace
refs and the commit-graph are disabled for every git invocation: a replacement would make the
verifier check objects other than the ones the history actually names, and a commit-graph file is
an unverified cache of parents that git trusts while walking history. Either would let the
repository under test decide what its own ancestry is.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterable
from pathlib import Path
from types import TracebackType
from typing import IO

from rewrite_verify.exitcodes import BadInput, Unclassifiable

_GIT = ("git", "-c", "core.useReplaceRefs=false", "-c", "core.commitGraph=false")


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C", GIT_TERMINAL_PROMPT="0")
    return env


class Repo:
    """A repository opened for reading. Use as a context manager."""

    def __init__(self, path: Path, label: str) -> None:
        self.path = path
        self.label = label
        self._env = _env()
        try:
            git_dir = self._run("rev-parse", "--git-dir").strip()
        except BadInput as exc:
            raise BadInput(f"{label} {path}: not a git repository") from exc
        if self._run("rev-parse", "--is-shallow-repository").strip() != "false":
            raise BadInput(f"{label} {path}: shallow repository; history is incomplete")
        common_dir = self._run("rev-parse", "--git-common-dir").strip()
        for d in (git_dir, common_dir):  # a linked worktree reads grafts from the common dir
            gd = Path(d) if Path(d).is_absolute() else path / d
            if (gd / "info" / "grafts").exists():
                raise BadInput(f"{label} {path}: info/grafts rewrites parents; remove it first")
        fmt = self._run("rev-parse", "--show-object-format").strip()
        if fmt not in ("sha1", "sha256"):
            raise Unclassifiable(f"{label} {path}: unknown object format {fmt!r}")
        self.object_format = fmt
        self.width = 40 if fmt == "sha1" else 64
        self._batch = subprocess.Popen(
            [*_GIT, "-C", str(path), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=self._env,
        )
        self._ancestor_cache: dict[tuple[str, str], bool] = {}

    # -- process plumbing ----------------------------------------------------------------------

    def _run(self, *args: str, stdin: bytes | None = None) -> str:
        proc = subprocess.run(
            [*_GIT, "-C", str(self.path), *args],
            input=stdin,
            env=self._env,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise BadInput(f"{self.label}: git {' '.join(args[:2])} failed: {err}")
        return proc.stdout.decode("utf-8", "surrogateescape")

    def close(self) -> None:
        if self._batch.stdin:
            self._batch.stdin.close()
        self._batch.wait()
        if self._batch.stdout:
            self._batch.stdout.close()

    def __enter__(self) -> Repo:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # -- objects -------------------------------------------------------------------------------

    def read(self, oid: str) -> tuple[str, bytes] | None:
        """``(type, content)`` of an object, or None if the repository does not have it."""
        stdin: IO[bytes] | None = self._batch.stdin
        stdout: IO[bytes] | None = self._batch.stdout
        assert stdin is not None and stdout is not None
        stdin.write(oid.encode("ascii") + b"\n")
        stdin.flush()
        header = stdout.readline()
        if header.endswith(b" missing\n"):
            return None
        parts = header.split()
        if len(parts) != 3 or parts[0].decode("ascii") != oid:
            raise Unclassifiable(f"{self.label}: unexpected cat-file header {header!r}")
        size = int(parts[2])
        data = stdout.read(size + 1)
        if len(data) != size + 1 or data[-1:] != b"\n":
            raise Unclassifiable(f"{self.label}: short read for {oid}")
        return parts[1].decode("ascii"), data[:-1]

    def read_typed(self, oid: str, want: str) -> bytes:
        got = self.read(oid)
        if got is None:
            raise Unclassifiable(f"{self.label}: object {oid} is missing")
        kind, data = got
        if kind != want:
            raise Unclassifiable(f"{self.label}: {oid} is a {kind}, expected a {want}")
        return data

    # -- refs and history ----------------------------------------------------------------------

    def refs(self) -> dict[str, str]:
        """Every ref (name → object id it names directly, unpeeled)."""
        out: dict[str, str] = {}
        for line in self._run("for-each-ref", "--format=%(objectname) %(refname)").splitlines():
            oid, name = line.split(" ", 1)
            out[name] = oid
        return out

    def detached_head(self) -> str | None:
        """The object ``HEAD`` names when it is detached; None when it is a symbolic ref.

        ``for-each-ref`` does not list ``HEAD``. A symbolic ``HEAD`` names a ref that is checked
        or out of scope like any other; a detached one names an object directly, and that object
        is what a clone of this repository checks out."""
        proc = subprocess.run(
            [*_GIT, "-C", str(self.path), "symbolic-ref", "-q", "HEAD"],
            env=self._env,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            return None
        if proc.returncode != 1:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise Unclassifiable(f"{self.label}: cannot read HEAD: {err}")
        return self._run("rev-parse", "--verify", "--end-of-options", "HEAD").strip()

    def refuse_replace_refs(self) -> None:
        """filter-repo's fast-export follows ``refs/replace/``: the rewrite would carry the
        replacement objects, not the history this verifier reads (DESIGN.md §4a). No rule."""
        found = sorted(r for r in self.refs() if r.startswith("refs/replace/"))
        if found:
            raise Unclassifiable(
                f"{self.label} has {len(found)} replace ref(s) ({found[0]}...): filter-repo "
                "rewrites the replaced history, so the rewrite grafts the replacement objects in; "
                "remove them (git replace -d) before rewriting, or verify without them"
            )

    def missing_objects(self, tips: Iterable[str]) -> list[str]:
        """Objects reachable from ``tips`` (commits, trees, blobs) that the repository lacks.

        The verifier compares trees by id and never reads a blob whose id is unchanged, so a
        repository with the blob deleted would otherwise pass."""
        tip_list = sorted(set(tips))
        if not tip_list:
            return []
        out = self._run(
            "rev-list",
            "--objects",
            "--missing=print",
            "--stdin",
            stdin="\n".join(tip_list).encode(),
        )
        return [line[1:] for line in out.splitlines() if line.startswith("?")]

    def rev_list(self, tips: Iterable[str]) -> list[str]:
        """Commits reachable from ``tips``, parents before children, in git's topo order."""
        tip_list = sorted(set(tips))
        if not tip_list:
            return []
        out = self._run(
            "rev-list", "--topo-order", "--reverse", "--stdin", stdin="\n".join(tip_list).encode()
        )
        return out.split()

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        key = (ancestor, descendant)
        if key not in self._ancestor_cache:
            proc = subprocess.run(
                [*_GIT, "-C", str(self.path), "merge-base", "--is-ancestor", ancestor, descendant],
                env=self._env,
                capture_output=True,
                check=False,
            )
            if proc.returncode not in (0, 1):
                raise Unclassifiable(f"{self.label}: merge-base failed for {ancestor} {descendant}")
            self._ancestor_cache[key] = proc.returncode == 0
        return self._ancestor_cache[key]
