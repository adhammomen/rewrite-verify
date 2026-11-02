"""The verifier: does POST equal PRE under the declared filter, commit by commit (DESIGN.md §3)?

Checks run in the order DESIGN.md §3 fixes, so "the first violation" is repeatable. With
``stop_at_first`` (the default) the run ends at the first violation; otherwise every violation
that can be established is collected.
"""

from __future__ import annotations

import codecs
import contextlib
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from rewrite_verify.commitmap import CommitMap
from rewrite_verify.exitcodes import BadInput, Unclassifiable
from rewrite_verify.filterspec import Filter, Identity, _filename_matches
from rewrite_verify.gitrepo import Repo
from rewrite_verify.objects import (
    GITLINK_MODE,
    Commit,
    Entry,
    Person,
    Tag,
    canonical_mode,
    canonical_order,
    parse_commit,
    parse_tag,
    parse_tree,
)

CHECKED_NAMESPACES = ("refs/heads/", "refs/tags/")
REPLACE = "refs/replace/"
# Character sets a re-encoded message may come from (§3.6a), by Python's canonical codec name.
# Each is a charset iconv also implements. Python codecs that are not charsets (unicode_escape,
# punycode, idna, undefined...) would let a forged post derive arbitrary text from the pre bytes,
# so any name outside this set is UNCLASSIFIABLE.
TRANSCODABLE = frozenset(
    ["ascii", "big5", "big5hkscs", "cp437", "cp850", "cp866", "cp932", "cp949", "cp950"]
    + [f"cp{n}" for n in range(1250, 1259)]
    + ["euc_jp", "euc_kr", "gb18030", "gb2312", "gbk", "iso2022_jp"]
    + [f"iso8859-{n}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16)]
    + ["koi8-r", "koi8-u", "mac-roman", "shift_jis", "tis-620"]
    + ["utf-16", "utf-16-be", "utf-16-le", "utf-32", "utf-8"]
)
_WS = re.compile(rb"\s+")
EMPTY_TREES = frozenset(
    [
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
        "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
    ]
)


@dataclass(frozen=True)
class Violation:
    kind: str
    detail: str
    pre_commit: str | None = None
    post_commit: str | None = None
    subject: str | None = None
    ref: str | None = None
    path: str | None = None


@dataclass
class Report:
    violations: list[Violation] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    commits: int = 0
    pruned: int = 0
    refs: int = 0

    @property
    def ok(self) -> bool:
        return not self.violations


class _Stop(Exception):
    pass


@dataclass(frozen=True)
class _TreeDiff:
    kind: str
    path: bytes
    detail: str


def _p(path: bytes) -> str:
    return path.decode("utf-8", "backslashreplace")


def _short(oid: str | None) -> str:
    return oid[:12] if oid else "(none)"


def expected_message(message: bytes, flt: Filter) -> bytes:
    """The message after ``strip_message_lines`` (DESIGN.md §3.3)."""
    if flt.strip_message_lines is None:
        return message
    lines = message.split(b"\n")
    kept = [ln for ln in lines if not flt.strip_message_lines.fullmatch(ln)]
    if len(kept) == len(lines):
        return message
    return b"\n".join(kept).rstrip(b"\n") + b"\n"


def _lines(data: bytes) -> list[bytes]:
    """The lines of ``data``; a final newline ends the last line rather than opening one."""
    return data.removesuffix(b"\n").split(b"\n")


def _first_line_diff(a: bytes, b: bytes) -> str:
    """Name the first line where ``b`` (post) departs from ``a`` (expected)."""
    al, bl = _lines(a), _lines(b)
    for i in range(max(len(al), len(bl))):
        n = i + 1
        if i >= len(bl):
            return f"post has no line {n} (expected {al[i]!r})"
        if i >= len(al):
            return f"expected no line {n}, post has {bl[i]!r}"
        if al[i] != bl[i]:
            return f"line {n}: expected {al[i]!r}, post has {bl[i]!r}"
    if a.endswith(b"\n"):
        return "post has no final newline"
    return "post has a final newline, expected none"


class Verifier:
    def __init__(
        self, pre: Repo, post: Repo, cmap: CommitMap, flt: Filter, *, stop_at_first: bool = True
    ) -> None:
        if not (pre.width == post.width == cmap.width):
            raise BadInput(
                f"hash widths differ: pre {pre.width}, post {post.width}, commit-map {cmap.width}"
            )
        self.pre, self.post, self.cmap, self.flt = pre, post, cmap, flt
        self.stop = stop_at_first
        self.report = Report()
        self._hash = hashlib.sha1 if pre.object_format == "sha1" else hashlib.sha256
        self._tree_memo: dict[tuple[str | None, str | None, bytes], _TreeDiff | None] = {}
        self._tree_cache: dict[tuple[int, str], dict[bytes, Entry]] = {}
        self._blob_memo: dict[str, str] = {}
        self._pre_commits: dict[str, Commit] = {}
        self._image: dict[str, str | None] = {}  # pre commit → post commit (pruned: its target)
        self._notes_seen: set[str] = set()

    # -- reporting -----------------------------------------------------------------------------

    def _violate(self, v: Violation) -> None:
        self.report.violations.append(v)
        if self.stop:
            raise _Stop

    def _note(self, text: str) -> None:
        if text not in self._notes_seen:
            self._notes_seen.add(text)
            self.report.notes.append(text)

    # -- object access -------------------------------------------------------------------------

    def _pre_commit(self, oid: str) -> Commit:
        c = self._pre_commits.get(oid)
        if c is None:
            c = parse_commit(oid, self.pre.read_typed(oid, "commit"), self.pre.width)
            self._pre_commits[oid] = c
        return c

    def _tree(self, side: int, oid: str) -> dict[bytes, Entry]:
        key = (side, oid)
        entries = self._tree_cache.get(key)
        if entries is None:
            repo = self.pre if side == 0 else self.post
            entries = parse_tree(oid, repo.read_typed(oid, "tree"), repo.width)
            if len(self._tree_cache) > 50_000:
                self._tree_cache.clear()
            self._tree_cache[key] = entries
        return entries

    def _expected_blob(self, oid: str) -> str:
        """Object id of the pre blob after the replacement rules (itself if no rule applies)."""
        if not self.flt.rewrites_blobs:
            return oid
        out = self._blob_memo.get(oid)
        if out is None:
            data = self.pre.read_typed(oid, "blob")
            new = self.flt.replace(data)
            out = oid if new == data else self._hash(b"blob %d\0" % len(new) + new).hexdigest()
            self._blob_memo[oid] = out
        return out

    # -- trees (DESIGN.md §3.2, §4) -----------------------------------------------------------

    def _dir_removed(self, path: bytes) -> bool:
        return any(_filename_matches(exp, path + b"/") for exp in self.flt.remove_paths)

    def compare_tree(
        self, pre: str | None, post: str | None, prefix: bytes = b""
    ) -> _TreeDiff | None:
        """First difference (in path byte order) between expected(pre) and post, or None."""
        key = (pre, post, prefix)
        if key in self._tree_memo:
            return self._tree_memo[key]
        a = self._tree(0, pre) if pre else {}
        b = self._tree(1, post) if post else {}
        best: _TreeDiff | None = None
        for name in a.keys() | b.keys():
            d = self._entry_diff(prefix + name, a.get(name), b.get(name))
            if d is not None and (best is None or d.path < best.path):
                best = d
        self._tree_memo[key] = best
        if best is None:
            for side, oid, entries in (("pre", pre, a), ("post", post, b)):
                if oid and not canonical_order(entries):
                    self._note(
                        f"canonicalised-tree: {side} tree {oid} ({_p(prefix) or '/'}) has entries "
                        f"out of git's order; post tree {post}, content identical"
                    )
        return best

    def _absent_expected(self, path: bytes, q: Entry) -> _TreeDiff | None:
        """Nothing is expected at ``path``; post has ``q`` there."""
        if q.is_tree:
            return self.compare_tree(None, q.oid, path + b"/")
        kind = "not-removed" if self.flt.removes(path) else "added"
        return _TreeDiff(kind, path, f"post has {q.raw_mode.decode()} {_short(q.oid)}")

    def _entry_diff(self, path: bytes, p: Entry | None, q: Entry | None) -> _TreeDiff | None:
        where = _p(path)
        if p is not None:
            canonical_mode(p.mode, where)
        if q is not None:
            canonical_mode(q.mode, where)
            if q.is_tree and q.oid in EMPTY_TREES:
                # fast-import never writes an empty tree; filter-repo cannot have produced it.
                return _TreeDiff("added", path, "post has an empty directory")
        if p is not None and p.is_tree:
            if self._dir_removed(path):
                if q is None:
                    return None
                return _TreeDiff("not-removed", path, "declared removed; post still has it")
            if q is None or q.is_tree:
                return self.compare_tree(p.oid, q.oid if q else None, path + b"/")
            if self.compare_tree(p.oid, None, path + b"/") is None:
                return self._absent_expected(path, q)  # the directory is expected to vanish
            return _TreeDiff(
                "entry-type-changed", path, "directory in pre, not a directory in post"
            )
        if p is None or self.flt.removes(path):
            return None if q is None else self._absent_expected(path, q)
        # A non-directory entry that should survive.
        if q is None:
            return _TreeDiff(
                "removed-undeclared", path, f"pre has {p.raw_mode.decode()} {_short(p.oid)}"
            )
        if q.is_tree:
            return _TreeDiff(
                "entry-type-changed", path, "not a directory in pre, directory in post"
            )
        want_mode = canonical_mode(p.mode, where)
        if q.mode != want_mode:
            return _TreeDiff(
                "mode-changed", path, f"{p.raw_mode.decode()} in pre, {q.raw_mode.decode()} in post"
            )
        if p.mode == GITLINK_MODE:
            if p.oid != q.oid:
                return _TreeDiff(
                    "submodule-changed", path, f"{_short(p.oid)} in pre, {_short(q.oid)} in post"
                )
        else:
            want = self._expected_blob(p.oid)
            if want != q.oid:
                if want == p.oid:
                    return _TreeDiff(
                        "blob-changed-undeclared",
                        path,
                        f"no rule changes {_short(p.oid)}; post has {_short(q.oid)}"
                        + self._blob_line_diff(p.oid, q.oid),
                    )
                return _TreeDiff(
                    "blob-replacement-mismatch",
                    path,
                    f"rules turn {_short(p.oid)} into {_short(want)}; post has {_short(q.oid)}",
                )
        if p.raw_mode != q.raw_mode:
            self._note(
                f"canonicalised-tree: {where} mode {p.raw_mode.decode()} written as "
                f"{q.raw_mode.decode()} (fast-import canonical form; content identical)"
            )
        return None

    def _blob_line_diff(self, pre_oid: str, post_oid: str) -> str:
        post = self.post.read(post_oid)
        if post is None or post[0] != "blob":
            return " (post blob missing)"
        return "; " + _first_line_diff(self.pre.read_typed(pre_oid, "blob"), post[1])

    # -- commits (DESIGN.md §3.1, §3.3-3.6) ---------------------------------------------------

    def _parent_image(self, parent: str) -> str | None:
        return self._image[parent]

    def _trim_parents(self, c: Commit) -> tuple[list[str], str | None, bool]:
        """filter-repo's ``_maybe_trim_extra_parents`` for this commit.

        Returns ``(parents, new_first_parent_if_degenerate, had_parents_pruned)``.
        """
        auto = self.flt.options.prune_empty == "auto"
        rows = [(self._parent_image(p), p, self.cmap.image(p) is None) for p in c.parents]
        kept = [(img, orig, rw) for img, orig, rw in rows if img is not None]
        had_pruned = len(kept) < len(c.parents) or (len(c.parents) == 1 and rows[0][2])
        parents = [img for img, _, _ in kept]
        if len(parents) < 2 or not auto:
            return parents, None, had_pruned
        seen: set[str] = set()
        uniq = []
        for img, orig, rw in kept:
            if img not in seen or not rw:
                uniq.append((img, orig, rw))
            seen.add(img)
        if len(uniq) < 2:
            return parents, uniq[0][0], had_pruned
        drop: list[int] = []
        for i, (img, orig, rw) in enumerate(uniq):
            if not rw:
                continue
            for j, (img2, orig2, _) in enumerate(uniq):
                if i == j or not self.post.is_ancestor(img, img2):
                    continue
                if self.pre.is_ancestor(orig, orig2):
                    continue
                drop.append(i)
                break
        trimmed = [row[0] for i, row in enumerate(uniq) if i not in drop]
        if len(trimmed) < 2:
            return parents, trimmed[0], had_pruned
        return trimmed, None, had_pruned

    def _post_tree(self, commit: str) -> str:
        return parse_commit(commit, self.post.read_typed(commit, "commit"), self.post.width).tree

    def _prune_reason(
        self, c: Commit, parents: list[str], degenerate_first: str | None, had_pruned: bool
    ) -> tuple[str, str | None] | None:
        """None if filter-repo with ``--prune-empty auto`` prunes ``c`` (its ``_prunable``);
        otherwise why it keeps it, and the path that still changes, if any."""
        if len(parents) >= 2 and degenerate_first is None:
            return "a non-degenerate merge", None
        pre_parent_tree = self._pre_commit(c.parents[0]).tree if c.parents else None
        started_empty = len(c.parents) < 2 and (
            c.tree == pre_parent_tree or (not c.parents and not self._tree(0, c.tree))
        )
        if started_empty:
            return None if had_pruned else ("an originally empty commit, no parent pruned", None)
        target = degenerate_first or (parents[0] if parents else None)
        d = self.compare_tree(c.tree, self._post_tree(target) if target else None)
        if d is None:
            return None
        return f"still changes {_p(d.path)} relative to its new parent ({d.kind})", _p(d.path)

    def _check_pruned(self, c: Commit) -> None:
        """``c`` maps to zero: was pruning it what filter-repo's declared options do?"""
        parents, degenerate_first, had_pruned = self._trim_parents(c)
        self._image[c.oid] = degenerate_first or (parents[0] if parents else None)
        self.report.pruned += 1
        base = dict(pre_commit=c.oid, subject=c.subject)
        if self.flt.options.prune_empty != "auto":
            self._violate(
                Violation("pruned-undeclared", "pruned but options.prune_empty = never", **base)
            )
            return
        why = self._prune_reason(c, parents, degenerate_first, had_pruned)
        if why is not None:
            self._violate(Violation("pruned-nonempty", why[0], path=why[1], **base))

    def _check_person(
        self, role: str, pre: Person, post: Person, base: dict[str, str | None]
    ) -> None:
        want: Identity = self.flt.map_identity(pre.ident)
        if want != post.ident:
            self._violate(
                Violation(
                    f"{role}-changed",
                    f"expected {Person(want, pre.timestamp, pre.tz).show()!r}, "
                    f"post has {post.show()!r}",
                    **base,
                )
            )
        if (pre.timestamp, pre.tz) != (post.timestamp, post.tz):
            self._violate(
                Violation(
                    f"{role}-date-changed",
                    f"{pre.timestamp.decode()} {pre.tz.decode()} in pre, "
                    f"{post.timestamp.decode()} {post.tz.decode()} in post",
                    **base,
                )
            )

    def _check_message(self, pre_msg: bytes, post_msg: bytes, base: dict[str, str | None]) -> None:
        want = expected_message(pre_msg, self.flt)
        if want == post_msg:
            return
        detail = _first_line_diff(want, post_msg)
        if _WS.sub(b"", want) == _WS.sub(b"", post_msg):
            if self.flt.options.allow_message_whitespace:
                self._note(f"message-whitespace in {base.get('pre_commit')}: {detail}")
                return
            self._violate(Violation("message-whitespace", detail, **base))
            return
        self._violate(Violation("message-edited", detail, **base))

    def _check_commit_message(self, c: Commit, n: Commit, base: dict[str, str | None]) -> None:
        """Message and ``encoding`` header (DESIGN.md §3.3, §3.6a).

        filter-repo runs ``fast-export --reencode=yes`` unless ``--preserve-commit-encoding``:
        a message whose ``encoding`` header iconv can decode is re-encoded to UTF-8 and the header
        dropped; one it cannot decode keeps its header and bytes.
        """
        if n.encoding == c.encoding:
            self._check_message(c.message, n.message, base)
            return
        enc = c.encoding.decode("ascii", "replace") if c.encoding is not None else None
        if enc is None or n.encoding is not None or self.flt.options.preserve_commit_encoding:
            self._violate(
                Violation("encoding-changed", f"{c.encoding!r} -> {n.encoding!r}", **base)
            )
            return
        try:
            known = codecs.lookup(enc).name in TRANSCODABLE
        except LookupError:
            known = False
        if not known:
            raise Unclassifiable(
                f"commit {c.oid}: post re-encoded the message from {enc!r}, not a character set "
                "this verifier can decode"
            )
        try:
            text = c.message.decode(enc)
        except UnicodeError:
            self._violate(
                Violation(
                    "encoding-changed",
                    f"pre message is not valid {enc}; fast-export keeps such a message and its "
                    "encoding header, post dropped the header",
                    **base,
                )
            )
            return
        self._note(f"re-encoded: {c.oid} message {enc} -> UTF-8, encoding header dropped")
        self._check_message(text.encode("utf-8"), n.message, base)

    def _check_signatures(
        self,
        what: str,
        pre_sigs: tuple[bytes, ...],
        post_sigs: tuple[bytes, ...],
        base: dict[str, str | None],
    ) -> None:
        if post_sigs:
            names = ", ".join(s.decode() for s in post_sigs)
            self._violate(Violation("signature-added", f"post {what} carries {names}", **base))
        if pre_sigs:
            names = ", ".join(s.decode() for s in pre_sigs)
            text = (
                f"signature-dropped: {what} {base.get('pre_commit') or base.get('ref')} ({names})"
            )
            self._note(text)
            if not self.flt.options.allow_signature_drop:
                self._violate(Violation("signature-dropped", f"{names} not in post", **base))

    def _check_kept(self, c: Commit, new: str) -> None:
        self._image[c.oid] = new
        base: dict[str, str | None] = dict(pre_commit=c.oid, post_commit=new, subject=c.subject)
        got = self.post.read(new)
        if got is None or got[0] != "commit":
            self._violate(Violation("image-missing", "mapped commit is not in post", **base))
            return
        n = parse_commit(new, got[1], self.post.width)

        d = self.compare_tree(c.tree, n.tree)
        if d is not None:
            self._violate(Violation(d.kind, d.detail, path=_p(d.path), **base))
        self._check_commit_message(c, n, base)
        self._check_person("author", c.author, n.author, base)
        self._check_person("committer", c.committer, n.committer, base)

        parents, degenerate_first, had_pruned = self._trim_parents(c)
        if degenerate_first is not None and len(set(parents)) != len(parents):
            raise Unclassifiable(f"commit {c.oid}: degenerate merge kept with duplicate parents")
        if list(n.parents) != parents:
            self._violate(
                Violation(
                    _parent_kind(parents, list(n.parents)),
                    f"expected parents {[_short(x) for x in parents]}, "
                    f"post has {[_short(x) for x in n.parents]}",
                    **base,
                )
            )
        self._check_signatures("commit", c.signatures, n.signatures, base)
        if self.flt.options.prune_empty == "auto" and (
            self._prune_reason(c, parents, degenerate_first, had_pruned) is None
        ):
            self._violate(
                Violation(
                    "not-pruned",
                    "prune_empty = auto prunes this commit (it became empty); post kept it",
                    **base,
                )
            )

    # -- refs (DESIGN.md §3.7) and injection (§3.8) -------------------------------------------

    def _check_ref(self, name: str, pre_oid: str | None, post_oid: str | None) -> None:
        base: dict[str, str | None] = dict(ref=name)
        if pre_oid is None:
            self._violate(Violation("ref-extra", f"post has {name} -> {_short(post_oid)}", **base))
            return
        got = self.pre.read(pre_oid)
        if got is None:
            raise Unclassifiable(f"pre ref {name} names missing object {pre_oid}")
        if got[0] == "commit":
            want = self._image.get(pre_oid)
            if pre_oid not in self._image:
                raise Unclassifiable(f"pre ref {name}: {pre_oid} was not visited")
            if want is None:
                if post_oid is not None:
                    self._violate(
                        Violation("ref-extra", f"whole history pruned; post keeps {name}", **base)
                    )
                return
            if post_oid is None:
                self._violate(Violation("ref-missing", f"expected -> {_short(want)}", **base))
            elif post_oid != want:
                self._violate(
                    Violation(
                        "ref-unmapped",
                        f"expected -> {_short(want)}, post -> {_short(post_oid)}"
                        + (" (the pre-rewrite commit)" if post_oid == pre_oid else ""),
                        ref=name,
                    )
                )
            return
        if got[0] != "tag":
            raise Unclassifiable(
                f"pre ref {name} names a {got[0]}; only commits and tags have rules"
            )
        self._check_tag(name, parse_tag(pre_oid, got[1]), post_oid)

    def _check_tag(self, name: str, t: Tag, post_oid: str | None) -> None:
        base: dict[str, str | None] = dict(ref=name)
        if t.target_type != b"commit":
            raise Unclassifiable(f"tag {name} targets a {t.target_type.decode()}; no rule")
        if t.target not in self._image:
            raise Unclassifiable(f"tag {name}: target {t.target} was not visited")
        want_target = self._image[t.target]
        if want_target is None:
            if post_oid is not None:
                self._violate(Violation("ref-extra", "target history pruned; tag kept", **base))
            return
        if post_oid is None:
            self._violate(Violation("ref-missing", "annotated tag missing in post", **base))
            return
        got = self.post.read(post_oid)
        if got is None or got[0] != "tag":
            kind = got[0] if got else "missing object"
            self._violate(Violation("tag-edited", f"annotated in pre, {kind} in post", **base))
            return
        n = parse_tag(post_oid, got[1])
        if n.target != want_target:
            self._violate(
                Violation(
                    "ref-unmapped",
                    f"tag object points at {_short(n.target)}, expected {_short(want_target)}",
                    **base,
                )
            )
        if (n.name, n.target_type) != (t.name, t.target_type):
            self._violate(Violation("tag-edited", "tag name or target type changed", **base))
        if (t.tagger is None) != (n.tagger is None):
            self._violate(Violation("tag-edited", "tagger added or removed", **base))
        elif t.tagger is not None and n.tagger is not None:
            self._check_person("tagger", t.tagger, n.tagger, base)
        want_msg = expected_message(t.message, self.flt)
        if want_msg != n.message:
            self._violate(Violation("tag-edited", _first_line_diff(want_msg, n.message), **base))
        self._check_signatures(
            "tag",
            (b"tag-signature",) if t.signed else (),
            (b"tag-signature",) if n.signed else (),
            base,
        )

    def _check_injected(self, post_refs: dict[str, str]) -> None:
        images = self.cmap.images()
        pre_images = set(self.cmap.mapping) - images
        for oid in self.post.rev_list(post_refs.values()):
            if oid in images:
                continue
            if oid in pre_images:
                # A pre-rewrite commit left reachable: the ref or parent that reaches it is
                # reported by the parent (§3.5) or ref (§3.7) check, which says more.
                continue
            ref = next(
                (r for r in sorted(post_refs) if self.post.is_ancestor(oid, post_refs[r])), None
            )
            n = parse_commit(oid, self.post.read_typed(oid, "commit"), self.post.width)
            self._violate(
                Violation(
                    "injected-commit",
                    "reachable in post, not the image of any pre commit",
                    post_commit=oid,
                    subject=n.subject,
                    ref=ref,
                )
            )

    # -- driver --------------------------------------------------------------------------------

    def run(self) -> Report:
        with contextlib.suppress(_Stop):
            self._run()
        return self.report

    def _run(self) -> None:
        self.pre.refuse_replace_refs()
        pre_all, post_all = self.pre.refs(), self.post.refs()
        pre_refs = {r: o for r, o in pre_all.items() if r.startswith(CHECKED_NAMESPACES)}
        post_refs = {r: o for r, o in post_all.items() if r.startswith(CHECKED_NAMESPACES)}
        for side, refs in (("pre", pre_all), ("post", post_all)):
            skipped = sorted(
                r
                for r in refs
                if not r.startswith(CHECKED_NAMESPACES)
                and not (side == "post" and r.startswith(REPLACE))
            )
            if skipped:
                self._note(f"out of scope ({side}, not checked): {', '.join(skipped)}")
        if not pre_refs:
            raise BadInput("pre has no refs under refs/heads/ or refs/tags/")

        order = self.pre.rev_list(pre_refs.values())
        # 1. commit-map coverage (§3.1)
        for oid in order:
            if oid not in self.cmap.mapping:
                c = self._pre_commit(oid)
                self._violate(
                    Violation("commit-map-missing", "no commit-map entry", oid, subject=c.subject)
                )
        # 2. every pre commit, parents first
        for oid in order:
            if oid not in self.cmap.mapping:
                continue  # reported above (only reachable with stop_at_first off)
            c = self._pre_commit(oid)
            if any(p not in self._image for p in c.parents):
                continue  # a parent had no entry; already reported
            self.report.commits += 1
            new = self.cmap.image(oid)
            if new is None:
                self._check_pruned(c)
            else:
                self._check_kept(c, new)
        # 3. injected commits (§3.8), 3a. objects post needs but lacks, then 4. refs and tags
        # (§3.7), 4a. post replace refs
        self._check_injected(post_refs)
        for oid in self.post.missing_objects(post_refs.values()):
            self._violate(
                Violation("object-missing", f"{oid} is reachable in post but not present")
            )
        for name in sorted(pre_refs.keys() | post_refs.keys()):
            self.report.refs += 1
            self._check_ref(name, pre_refs.get(name), post_refs.get(name))
        self._check_post_head()
        for name in sorted(r for r in post_all if r.startswith(REPLACE)):
            self._check_post_replace_ref(name, post_all[name])

    def _check_post_head(self) -> None:
        """A detached ``HEAD`` in POST (DESIGN.md §3.7a) must name the image of a checked PRE
        commit. filter-repo moves a detached ``HEAD`` to the image of the commit it was on, so
        that shape passes with a note; anything else is ``ref-unmapped`` on ``HEAD``."""
        head = self.post.detached_head()
        if head is None:
            return
        self.report.refs += 1
        images = ((old, self.cmap.image(old)) for old in self._image)  # visited pre commits
        pre_of = {new: old for old, new in images if new is not None}
        if head in pre_of:
            for oid in self.post.missing_objects([head]):
                self._violate(
                    Violation("object-missing", f"{oid} is reachable in post but not present")
                )
            self._note(
                f"HEAD is detached at {_short(head)}, the image of pre {_short(pre_of[head])}"
            )
            return
        why = "not the image of any checked pre commit"
        if head in self.cmap.mapping:
            why += " (the pre-rewrite commit)"
        self._violate(
            Violation(
                "ref-unmapped",
                f"post HEAD is detached at {_short(head)}, {why}; a clone checks it out",
                ref="HEAD",
            )
        )

    def _check_post_replace_ref(self, name: str, target: str) -> None:
        """filter-repo's ``--replace-refs ...-and-add`` writes ``refs/replace/<old>`` pointing at
        the old commit's image. Anything else makes git show objects other than the history."""
        old = name[len(REPLACE) :]
        if old in self.cmap.mapping and self.cmap.image(old) == target:
            self._note(f"replace ref {name} -> {_short(target)} (old commit to its image)")
            return
        self._violate(
            Violation(
                "replace-ref",
                f"points at {_short(target)}; only refs/replace/<pre commit> -> its image is "
                "accepted, other replace refs change what git shows for that object",
                ref=name,
            )
        )


def _parent_kind(expected: list[str], actual: list[str]) -> str:
    if set(actual) < set(expected):
        return "parent-dropped"
    if set(actual) > set(expected):
        return "parent-added"
    if sorted(actual) == sorted(expected):
        return "parent-reordered"
    return "parent-changed"


def verify(
    pre: Path, post: Path, cmap: CommitMap, flt: Filter, *, stop_at_first: bool = True
) -> Report:
    with Repo(pre, "pre") as pre_repo, Repo(post, "post") as post_repo:
        return Verifier(pre_repo, post_repo, cmap, flt, stop_at_first=stop_at_first).run()
