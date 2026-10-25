"""Build small synthetic repositories object by object, then rewrite them with real filter-repo.

The edge cases need objects that porcelain will not write: non-canonical trees, commits
with ``encoding`` or ``gpgsig`` headers, signed tags, ``mergetag``. Everything is synthetic
(``example.invalid`` identities, fixed dates) and lives under a pytest temp directory.
"""

from __future__ import annotations

import shutil
import subprocess
import tomllib
from pathlib import Path

from fixtures.make_fixtures import _filter_repo, git_env
from rewrite_verify.commitmap import read_commit_map
from rewrite_verify.engine import Report, verify
from rewrite_verify.filterspec import parse_filter

EPOCH = 1_700_000_000
IDENT = b"Ada Example <ada@example.invalid>"
FAKE_SIG = (
    b"-----BEGIN PGP SIGNATURE-----\n\n"
    b"iQEzBAABCAAdFAKEFAKEFAKE\n=AAAA\n-----END PGP SIGNATURE-----\n"
)


class Scratch:
    def __init__(self, root: Path) -> None:
        self.root = root
        home = root / ".home"
        home.mkdir(parents=True, exist_ok=True)
        self.env = git_env(home)

    def git(self, repo: Path, *args: str, stdin: bytes | None = None) -> str:
        out = subprocess.run(
            ["git", "-C", str(repo), *args],
            input=stdin,
            env=self.env,
            check=True,
            capture_output=True,
        )
        return out.stdout.decode("utf-8", "replace").strip()

    def raw(self, repo: Path, *args: str) -> bytes:
        """Undecoded stdout, for object contents that are not UTF-8."""
        return subprocess.run(
            ["git", "-C", str(repo), *args], env=self.env, check=True, capture_output=True
        ).stdout

    def init(self, name: str) -> Path:
        repo = self.root / name
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], env=self.env, check=True)
        return repo

    # -- raw objects -----------------------------------------------------------------------------

    def obj(self, repo: Path, kind: str, data: bytes) -> str:
        return self.git(repo, "hash-object", "-t", kind, "-w", "--literally", "--stdin", stdin=data)

    def raw_tree(self, repo: Path, entries: list[tuple[bytes, bytes, str]]) -> str:
        """A tree with ``(mode, name, oid)`` entries written in exactly the given order."""
        data = b"".join(m + b" " + n + b"\0" + bytes.fromhex(o) for m, n, o in entries)
        return self.obj(repo, "tree", data)

    def tree(self, repo: Path, files: dict[str, bytes]) -> str:
        """A canonical tree holding ``files`` (path → content, mode 100644)."""
        top: dict[str, bytes] = {}
        subdirs: dict[str, dict[str, bytes]] = {}
        for path, content in files.items():
            head, _, rest = path.partition("/")
            if rest:
                subdirs.setdefault(head, {})[rest] = content
            else:
                top[head] = content
        entries = [(b"100644", n.encode(), self.obj(repo, "blob", c)) for n, c in top.items()]
        entries += [(b"40000", n.encode(), self.tree(repo, sub)) for n, sub in subdirs.items()]
        entries.sort(key=lambda e: e[1] + (b"/" if e[0] == b"40000" else b""))
        return self.raw_tree(repo, entries)

    def commit(
        self,
        repo: Path,
        tree: str,
        parents: list[str],
        n: int,
        message: bytes,
        extra_headers: bytes = b"",
    ) -> str:
        who = IDENT + b" %d +0000" % (EPOCH + n * 3600)
        head = b"tree " + tree.encode() + b"\n"
        head += b"".join(b"parent " + p.encode() + b"\n" for p in parents)
        head += b"author " + who + b"\ncommitter " + who + b"\n" + extra_headers
        return self.obj(repo, "commit", head + b"\n" + message)

    def tag(self, repo: Path, name: str, target: str, n: int, message: bytes) -> str:
        data = (
            b"object %s\ntype commit\ntag %s\ntagger %s %d +0000\n\n"
            % (target.encode(), name.encode(), IDENT, EPOCH + n * 3600)
        ) + message
        oid = self.git(repo, "mktag", stdin=data)
        self.ref(repo, f"refs/tags/{name}", oid)
        return oid

    def ref(self, repo: Path, name: str, oid: str) -> None:
        self.git(repo, "update-ref", name, oid)

    # -- rewrite and verify ----------------------------------------------------------------------

    def rewrite(self, pre: Path, name: str, *args: str) -> tuple[Path, Path]:
        """Mirror ``pre`` to ``name`` (bare), run filter-repo there; return (post, commit-map)."""
        post = self.root / name
        subprocess.run(
            # --mirror copies every ref (tags, replace refs), not only branches.
            ["git", "clone", "-q", "--mirror", "--no-local", str(pre), str(post)],
            env=self.env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [_filter_repo(), "--force", "--quiet", *args],
            cwd=post,
            env=self.env,
            check=True,
            capture_output=True,
        )
        cmap = self.root / f"{name}.commit-map"
        shutil.copyfile(post / "filter-repo" / "commit-map", cmap)
        return post, cmap

    def copy(self, post: Path, name: str) -> Path:
        dst = self.root / name
        shutil.copytree(post, dst, symlinks=True)
        return dst


def check(
    pre: Path, post: Path, cmap: Path, filter_toml: str, *, stop_at_first: bool = True
) -> Report:
    flt = parse_filter(tomllib.loads(filter_toml))
    return verify(pre, post, read_commit_map(cmap), flt, stop_at_first=stop_at_first)
