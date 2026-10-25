"""Edge cases, each on a synthetic repository rewritten by a real filter-repo run:
merges and octopus merges, degenerate merges from pruning, tags of both kinds, signatures,
replace refs, empty commits, non-canonical trees, and non-UTF-8 messages.

Every honest case is paired with a dishonest one that must fail with a named kind and commit.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from fixtures.scratch import FAKE_SIG, Scratch, check
from rewrite_verify.cli import main
from rewrite_verify.exitcodes import Exit, Unclassifiable
from rewrite_verify.gitrepo import Repo

REMOVE_S = 'remove_paths = ["s/"]\n'
AUTO = REMOVE_S + '[options]\nprune_empty = "auto"\n'
NEVER = REMOVE_S + '[options]\nprune_empty = "never"\n'


@pytest.fixture
def sc(tmp_path: Path) -> Scratch:
    return Scratch(tmp_path)


def subjects(sc: Scratch, repo: Path) -> dict[str, str]:
    out = sc.git(repo, "log", "--all", "--format=%H %s")
    return {line.split(" ", 1)[1]: line.split(" ", 1)[0] for line in out.splitlines()}


# -- merges, octopus, degenerate merges ------------------------------------------------------------


def merge_repo(sc: Scratch) -> Path:
    """main: r0 → m1 → M1 (merges side b1 → b2, which only touch s/) → octopus O of o1..o3."""
    pre = sc.init("pre")
    base = {"a": b"0\n", "s/x": b"0\n"}
    r0 = sc.commit(pre, sc.tree(pre, base), [], 0, b"root\n")
    m1 = sc.commit(pre, sc.tree(pre, {**base, "a": b"1\n"}), [r0], 1, b"main one\n")
    b1 = sc.commit(pre, sc.tree(pre, {**base, "s/x": b"1\n"}), [r0], 2, b"side one\n")
    b2 = sc.commit(pre, sc.tree(pre, {**base, "s/x": b"2\n"}), [b1], 3, b"side two\n")
    merged = {"a": b"1\n", "s/x": b"2\n"}
    m = sc.commit(pre, sc.tree(pre, merged), [m1, b2], 4, b"Merge side\n")
    tips = [
        sc.commit(pre, sc.tree(pre, {**merged, f"f{i}": b"%d\n" % i}), [m], 5 + i, b"o%d\n" % i)
        for i in (1, 2, 3)
    ]
    octo = {**merged, "f1": b"1\n", "f2": b"2\n", "f3": b"3\n"}
    o = sc.commit(pre, sc.tree(pre, octo), [m, *tips], 9, b"Octopus\n")
    sc.ref(pre, "refs/heads/main", o)
    sc.ref(pre, "refs/heads/side", b2)
    for i, tip in enumerate(tips, 1):  # keep each octopus leg reachable on its own
        sc.ref(pre, f"refs/heads/o{i}", tip)
    return pre


def test_octopus_and_degenerate_merge_pass_under_auto(sc: Scratch) -> None:
    pre = merge_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    # side one, side two and the merge that became degenerate are pruned.
    assert (report.commits, report.pruned) == (9, 3)
    octopus = sc.git(post, "rev-list", "--parents", "-n1", "main").split()
    assert len(octopus) == 5  # the commit and its four parents survive


def test_prune_never_keeps_everything_and_passes(sc: Scratch) -> None:
    pre = merge_repo(sc)
    args = ["--prune-empty", "never", "--prune-degenerate", "never"]
    post, cmap = sc.rewrite(pre, "post", *args, "--invert-paths", "--path", "s/")
    report = check(pre, post, cmap, NEVER)
    assert report.ok, report.violations
    assert (report.commits, report.pruned) == (9, 0)


def test_prune_mode_must_match_the_declaration(sc: Scratch) -> None:
    pre = merge_repo(sc)
    names = subjects(sc, pre)
    auto_post, auto_map = sc.rewrite(pre, "auto", "--invert-paths", "--path", "s/")
    v = check(pre, auto_post, auto_map, NEVER).violations[0]
    assert (v.kind, v.pre_commit) == ("pruned-undeclared", names["side one"])
    args = ["--prune-empty", "never", "--prune-degenerate", "never"]
    never_post, never_map = sc.rewrite(pre, "never", *args, "--invert-paths", "--path", "s/")
    v = check(pre, never_post, never_map, AUTO).violations[0]
    assert (v.kind, v.pre_commit) == ("not-pruned", names["side one"])


@pytest.mark.parametrize(
    ("callback", "kind"),
    [
        ("commit.parents = commit.parents[:3]", "parent-dropped"),
        (
            "commit.parents = [commit.parents[1], commit.parents[0], *commit.parents[2:]]",
            "parent-reordered",
        ),
    ],
)
def test_octopus_parent_tampering_fails_at_the_octopus(
    sc: Scratch, callback: str, kind: str
) -> None:
    pre = merge_repo(sc)
    cb = f"if len(commit.parents) == 4:\n    {callback}\n"
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/", "--commit-callback", cb)
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.subject) == (kind, "Octopus")


# -- tags ------------------------------------------------------------------------------------------


def tag_repo(sc: Scratch) -> tuple[Path, Path, Path]:
    pre = sc.init("pre")
    c0 = sc.commit(pre, sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"}), [], 0, b"root\n")
    c1 = sc.commit(pre, sc.tree(pre, {"a": b"1\n", "s/k": b"k\n"}), [c0], 1, b"second\n")
    sc.ref(pre, "refs/heads/main", c1)
    sc.ref(pre, "refs/tags/light", c0)
    sc.tag(pre, "annotated", c1, 2, b"Release notes\n")
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    return pre, post, cmap


def test_tags_of_both_kinds_pass(sc: Scratch) -> None:
    pre, post, cmap = tag_repo(sc)
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    assert report.refs == 3


def test_tag_tampering_is_reported_on_the_tag(sc: Scratch) -> None:
    pre, post, cmap = tag_repo(sc)
    root = sc.git(post, "rev-list", "--max-parents=0", "main")
    main = sc.git(post, "rev-parse", "main")

    def retag(repo: Path, target: str, message: bytes) -> None:
        # Same tagger and date as the honest tag: only the named difference remains.
        sc.git(repo, "update-ref", "-d", "refs/tags/annotated")
        sc.tag(repo, "annotated", target, 2, message)

    cases: dict[str, tuple[Callable[[Path], object], str, str]] = {
        "light-deleted": (
            lambda r: sc.git(r, "update-ref", "-d", "refs/tags/light"),
            "ref-missing",
            "refs/tags/light",
        ),
        "light-moved": (lambda r: sc.ref(r, "refs/tags/light", main), "ref-unmapped", "light"),
        "extra-tag": (lambda r: sc.ref(r, "refs/tags/sneaky", root), "ref-extra", "sneaky"),
        "annotated-to-light": (
            lambda r: sc.ref(r, "refs/tags/annotated", main),
            "tag-edited",
            "annotated",
        ),
        "annotated-retargeted": (
            lambda r: retag(r, root, b"Release notes\n"),
            "ref-unmapped",
            "annotated",
        ),
        "annotated-message-edited": (
            lambda r: retag(r, main, b"Release notes, edited\n"),
            "tag-edited",
            "annotated",
        ),
    }
    for name, (mutate, kind, ref) in cases.items():
        dst = sc.copy(post, name)
        mutate(dst)
        v = check(pre, dst, cmap, AUTO).violations[0]
        assert (name, v.kind, v.ref) == (name, kind, ref if "/" in ref else f"refs/tags/{ref}")


# -- signatures ------------------------------------------------------------------------------------


def signed_repo(sc: Scratch) -> tuple[Path, dict[str, str]]:
    """A signed commit, a merge carrying a mergetag, and a signed annotated tag."""
    pre = sc.init("pre")
    t0 = sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"})
    c0 = sc.commit(pre, t0, [], 0, b"root\n")
    sig = b"gpgsig " + FAKE_SIG.rstrip(b"\n").replace(b"\n", b"\n ") + b"\n"
    c1 = sc.commit(pre, sc.tree(pre, {"a": b"1\n", "s/k": b"k\n"}), [c0], 1, b"signed\n", sig)
    side = sc.commit(
        pre, sc.tree(pre, {"a": b"0\n", "b": b"b\n", "s/k": b"k\n"}), [c0], 2, b"side\n"
    )
    side_tag = sc.tag(pre, "side-v1", side, 3, b"side release\n" + FAKE_SIG)
    raw_tag = sc.raw(pre, "cat-file", "tag", side_tag)
    mergetag = b"mergetag " + raw_tag.rstrip(b"\n").replace(b"\n", b"\n ") + b"\n"
    both = sc.tree(pre, {"a": b"1\n", "b": b"b\n", "s/k": b"k\n"})
    m = sc.commit(pre, both, [c1, side], 4, b"Merge tag side-v1\n", mergetag)
    sc.ref(pre, "refs/heads/main", m)
    return pre, subjects(sc, pre)


def test_dropped_signatures_fail_unless_declared_and_are_always_reported(sc: Scratch) -> None:
    pre, names = signed_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    full = check(pre, post, cmap, AUTO, stop_at_first=False)
    dropped = [(v.kind, v.subject or v.ref) for v in full.violations]
    assert dropped == [
        ("signature-dropped", "signed"),
        ("signature-dropped", "Merge tag side-v1"),
        ("signature-dropped", "refs/tags/side-v1"),
    ]
    assert full.violations[0].pre_commit == names["signed"]

    allowed = check(pre, post, cmap, AUTO + "allow_signature_drop = true\n")
    assert allowed.ok, allowed.violations
    sig_notes = [n for n in allowed.notes if n.startswith("signature-dropped:")]
    assert len(sig_notes) == 3  # passing never hides a dropped signature


# -- replace refs ----------------------------------------------------------------------------------


def test_replace_ref_in_pre_is_unclassifiable(
    sc: Scratch, capsys: pytest.CaptureFixture[str]
) -> None:
    pre = sc.init("pre")
    c0 = sc.commit(pre, sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"}), [], 0, b"root\n")
    c1 = sc.commit(pre, sc.tree(pre, {"a": b"1\n", "s/k": b"k\n"}), [c0], 1, b"real\n")
    fake = sc.commit(pre, sc.tree(pre, {"a": b"FAKE\n"}), [c0], 2, b"replacement\n")
    sc.ref(pre, "refs/heads/main", c1)
    sc.ref(pre, f"refs/replace/{c1}", fake)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    # filter-repo followed the replace ref: post history carries the replacement's content.
    assert sc.git(post, "cat-file", "blob", "main:a") == "FAKE"
    with Repo(pre, "pre") as repo, pytest.raises(Unclassifiable, match="replace ref"):
        repo.refuse_replace_refs()
    flt = sc.root / "filter.toml"
    flt.write_text(AUTO)
    argv = [str(pre), str(post), "--commit-map", str(cmap), "--filter", str(flt)]
    assert main(argv) == Exit.UNCLASSIFIABLE
    assert "replace ref(s) (refs/replace/" in capsys.readouterr().err


# -- empty commits ---------------------------------------------------------------------------------


def empty_repo(sc: Scratch) -> Path:
    pre = sc.init("pre")
    t = sc.tree(pre, {"a": b"0\n"})
    c0 = sc.commit(pre, t, [], 0, b"root\n")
    c1 = sc.commit(pre, t, [c0], 1, b"originally empty\n")
    c2 = sc.commit(pre, sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"}), [c1], 2, b"only secrets\n")
    c3 = sc.commit(pre, sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"}), [c2], 3, b"empty after\n")
    sc.ref(pre, "refs/heads/main", c3)
    return pre


def test_originally_empty_commits_follow_filter_repo(sc: Scratch) -> None:
    pre = empty_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    # "originally empty" is kept (no parent pruned); "only secrets" became empty and is pruned;
    # "empty after" was empty in pre and its parent was pruned, so it goes too.
    assert sc.git(post, "log", "--format=%s", "main").splitlines() == ["originally empty", "root"]
    assert report.pruned == 2


def test_pruning_an_originally_empty_commit_fails(sc: Scratch) -> None:
    pre = empty_repo(sc)
    names = subjects(sc, pre)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    # Drop "originally empty" by hand: main moves back to root, its commit-map entry becomes zero.
    root = sc.git(post, "rev-parse", "main^")
    empty = names["originally empty"]
    sc.ref(post, "refs/heads/main", root)
    lines = cmap.read_text().splitlines()
    zero = "0" * 40
    cmap.write_text(
        "\n".join(ln if not ln.startswith(empty) else f"{empty} {zero}" for ln in lines)
    )
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.pre_commit) == ("pruned-nonempty", empty)
    assert v.detail == "an originally empty commit, no parent pruned"


def test_a_callback_that_skips_a_commit_leaves_a_hole_in_the_commit_map(sc: Scratch) -> None:
    pre = empty_repo(sc)
    cb = 'if commit.message == b"originally empty\\n":\n    commit.skip(commit.first_parent())\n'
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/", "--commit-callback", cb)
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.subject) == ("commit-map-missing", "originally empty")


# -- the canonicalised-tree case -------------------------------------------------------------------


def noncanonical_repo(sc: Scratch) -> Path:
    pre = sc.init("pre")
    a = sc.obj(pre, "blob", b"alpha\n")
    b = sc.obj(pre, "blob", b"beta\n")
    k = sc.obj(pre, "blob", b"key\n")
    sub = sc.raw_tree(pre, [(b"100644", b"k", k)])
    # 100664 (old git's group-writable mode), and entries out of order: b before a.
    tree = sc.raw_tree(pre, [(b"100664", b"b", b), (b"100644", b"a", a), (b"40000", b"s", sub)])
    c0 = sc.commit(pre, tree, [], 0, b"old tooling\n")
    c1 = sc.commit(pre, sc.tree(pre, {"a": b"alpha\n", "b": b"beta 2\n"}), [c0], 1, b"next\n")
    sc.ref(pre, "refs/heads/main", c1)
    return pre


def test_canonicalised_tree_passes_with_notes(sc: Scratch) -> None:
    pre = noncanonical_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    canon = [n for n in report.notes if n.startswith("canonicalised-tree:")]
    assert any("b mode 100664 written as 100644" in n for n in canon)
    assert any("out of git's order" in n for n in canon)


def test_a_real_mode_change_is_not_a_canonicalisation(sc: Scratch) -> None:
    pre = noncanonical_repo(sc)
    cb = (
        'if commit.message == b"next\\n":\n'
        "    for ch in commit.file_changes:\n"
        '        ch.mode = b"100755"\n'
    )
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/", "--commit-callback", cb)
    v = check(pre, post, cmap, AUTO).violations[0]
    # The callback re-emits every file of "next"; "a" is the first path in byte order.
    assert (v.kind, v.subject, v.path) == ("mode-changed", "next", "a")


# -- non-UTF-8 messages and the encoding header ----------------------------------------------------


ENCODED = [
    (b"encoding ISO-8859-1\n", b"Caf\xe9 latin\n"),  # transcoded to UTF-8, header dropped
    (b"", b"Raw \xe9 bytes\n"),  # no header: bytes pass through untouched
    (b"encoding utf8\n", b"Lower utf8 \xc3\xa9\n"),  # valid: header dropped
    (b"encoding X-BOGUS\n", b"Bogus \xe9\n"),  # iconv cannot open it: kept as is
    (b"encoding UTF-8\n", b"Bad utf8 \xe9\n"),  # invalid bytes: kept as is
]


def encoding_repo(sc: Scratch) -> Path:
    pre = sc.init("pre")
    tree = sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"})
    parent: list[str] = []
    for i, (header, message) in enumerate(ENCODED):
        tree = sc.tree(pre, {"a": b"%d\n" % i, "s/k": b"k\n"})
        parent = [sc.commit(pre, tree, parent, i, message, header)]
    sc.ref(pre, "refs/heads/main", parent[0])
    return pre


def test_reencoding_matches_fast_export(sc: Scratch) -> None:
    pre = encoding_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    assert sum(n.startswith("re-encoded:") for n in report.notes) == 2
    first = sc.git(post, "log", "--reverse", "--format=%s", "main").splitlines()[0]
    assert first == "Café latin"


def test_preserved_encoding_passes_only_when_declared(sc: Scratch) -> None:
    pre = encoding_repo(sc)
    kept, kept_map = sc.rewrite(
        pre, "kept", "--preserve-commit-encoding", "--invert-paths", "--path", "s/"
    )
    declared = AUTO + "preserve_commit_encoding = true\n"
    assert check(pre, kept, kept_map, declared).ok
    # A post that re-encoded does not match a declaration that says the encoding was preserved.
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    v = check(pre, post, cmap, declared).violations[0]
    assert (v.kind, v.subject) == ("encoding-changed", "Café latin")


@pytest.mark.parametrize(
    ("find", "subject"),
    [(b"Bogus", "Bogus \ufffd"), (b"Caf\xc3\xa9", "Caf\xe9 latin")],  # kept raw; transcoded
)
def test_editing_a_non_utf8_message_fails(sc: Scratch, find: bytes, subject: str) -> None:
    pre = encoding_repo(sc)
    cb = f"return message.replace({find!r}, b'EDITED')"
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/", "--message-callback", cb)
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.subject) == ("message-edited", subject)
    assert "EDITED" in v.detail


def edit_post_commit(
    sc: Scratch, post: Path, cmap: Path, marker: bytes, edit: Callable[[bytes], bytes]
) -> Path:
    """Rewrite the post commit whose raw object contains ``marker`` (and re-parent its
    descendants on main); return a commit-map pointing at the edited commits."""
    renamed: dict[str, str] = {}
    for oid in sc.git(post, "rev-list", "--reverse", "main").split():
        raw = sc.raw(post, "cat-file", "commit", oid)
        new_raw = edit(raw) if marker in raw else raw
        for old, new in renamed.items():
            new_raw = new_raw.replace(b"parent " + old.encode(), b"parent " + new.encode())
        if new_raw != raw:
            renamed[oid] = sc.obj(post, "commit", new_raw)
    assert renamed, "marker not found"
    sc.ref(post, "refs/heads/main", renamed.get(sc.git(post, "rev-parse", "main"), "main"))
    text = cmap.read_text()
    for old, new in renamed.items():
        text = text.replace(old, new)
    out = cmap.with_name("edited.commit-map")
    out.write_text(text)
    return out


def test_dropping_the_header_of_an_undecodable_message_fails(sc: Scratch) -> None:
    pre = encoding_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    # "Bad utf8" is not valid UTF-8, so fast-export keeps it and its header; post dropped it.
    edited = edit_post_commit(
        sc, post, cmap, b"Bad utf8", lambda raw: raw.replace(b"encoding UTF-8\n", b"")
    )
    v = check(pre, post, edited, AUTO).violations[0]
    assert v.kind == "encoding-changed"
    assert "not valid UTF-8" in v.detail


def test_a_signature_in_post_is_signature_added(sc: Scratch) -> None:
    pre = encoding_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    header = b"gpgsig " + FAKE_SIG.rstrip(b"\n").replace(b"\n", b"\n ") + b"\n"
    edited = edit_post_commit(
        sc, post, cmap, b"Raw \xe9", lambda raw: raw.replace(b"\n\nRaw", b"\n" + header + b"\nRaw")
    )
    v = check(pre, post, edited, AUTO).violations[0]
    assert (v.kind, v.detail) == ("signature-added", "post commit carries gpgsig")


def test_reencoding_from_an_encoding_python_lacks_is_unclassifiable(sc: Scratch) -> None:
    pre = encoding_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    # Simulate an iconv that knows X-BOGUS: that post commit loses its header.
    edited = edit_post_commit(
        sc, post, cmap, b"encoding X-BOGUS", lambda raw: raw.replace(b"encoding X-BOGUS\n", b"")
    )
    with pytest.raises(Unclassifiable, match="X-BOGUS"):
        check(pre, post, edited, AUTO)


# -- the detail line for an edited message -------------------------------------------------------


def message_repo(sc: Scratch) -> Path:
    pre = sc.init("pre")
    tree = sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"})
    c = sc.commit(pre, tree, [], 0, b"Subject\n\nBody one\nBody two\n")
    sc.ref(pre, "refs/heads/main", c)
    return pre


@pytest.mark.parametrize(
    ("edit", "kind", "detail"),
    [
        (
            lambda raw: raw.replace(b"Body two\n", b""),
            "message-edited",
            "post has no line 4 (expected b'Body two')",
        ),
        (
            lambda raw: raw.replace(b"Body one\n", b""),
            "message-edited",
            "line 3: expected b'Body one', post has b'Body two'",
        ),
        (
            lambda raw: raw + b"Body three\n",
            "message-edited",
            "expected no line 5, post has b'Body three'",
        ),
        (lambda raw: raw[:-1], "message-whitespace", "post has no final newline"),
        (
            lambda raw: raw + b"\n",
            "message-whitespace",
            "expected no line 5, post has b''",
        ),
    ],
    ids=[
        "last-line-dropped",
        "middle-line-dropped",
        "line-added",
        "no-final-newline",
        "blank-added",
    ],
)
def test_message_detail_names_the_missing_or_extra_line(
    sc: Scratch, edit: Callable[[bytes], bytes], kind: str, detail: str
) -> None:
    """The detail counts the lines the message has: a post that lost a line says which line
    it has not got, instead of ``post has None`` or a phantom empty line after the final newline."""
    pre = message_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    edited = edit_post_commit(sc, post, cmap, b"Body two", edit)
    v = check(pre, post, edited, AUTO).violations[0]
    assert (v.kind, v.detail) == (kind, detail)
