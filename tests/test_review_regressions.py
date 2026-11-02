"""Regressions from the security review (review/security-review.md), one per finding.

Each rebuilds the reviewer's payload on a synthetic repository and asserts the verdict the fixed
verifier gives. Findings 1 and 2 were false PASSes; the rest were crashes, wrong exit codes or a
wrong verdict on an honest rewrite. The last section turns the review's detached-HEAD lead into a
payload: it was a false PASS too.
"""

from __future__ import annotations

import struct
import subprocess
from pathlib import Path

import pytest

from fixtures.scratch import Scratch, check
from rewrite_verify import cli
from rewrite_verify.cli import main
from rewrite_verify.exitcodes import BadInput, Exit, Unclassifiable
from rewrite_verify.filterspec import parse_filter
from rewrite_verify.gitrepo import Repo
from test_edges import AUTO, edit_post_commit


@pytest.fixture
def sc(tmp_path: Path) -> Scratch:
    return Scratch(tmp_path)


def run_cli(sc: Scratch, pre: Path, post: Path, cmap: Path, filter_toml: str) -> int:
    flt = sc.root / "filter.toml"
    flt.write_text(filter_toml)
    return main([str(pre), str(post), "--commit-map", str(cmap), "--filter", str(flt)])


# -- 1. ancestry must come from the objects, not from POST's caches -------------------------------


def _patch_commit_graph(graph: Path, child: str, new_parent: str) -> None:
    """Point ``child``'s first parent at ``new_parent`` inside a commit-graph file (checksum left
    stale; git does not verify it on load)."""
    b = bytearray(graph.read_bytes())
    assert b[:4] == b"CGPH"
    chunks = {}
    for i in range(b[6] + 1):
        cid = bytes(b[8 + 12 * i : 12 + 12 * i])
        chunks[cid] = struct.unpack(">Q", b[12 + 12 * i : 20 + 12 * i])[0]
    oidl, cdat = chunks[b"OIDL"], chunks[b"CDAT"]
    oids = [bytes(b[oidl + 20 * i : oidl + 20 * i + 20]) for i in range((cdat - oidl) // 20)]
    ci, ei = oids.index(bytes.fromhex(child)), oids.index(bytes.fromhex(new_parent))
    b[cdat + 36 * ci + 20 : cdat + 36 * ci + 24] = struct.pack(">I", ei)
    graph.write_bytes(bytes(b))


def test_a_forged_commit_graph_cannot_hide_a_dropped_octopus_parent(sc: Scratch) -> None:
    pre = sc.init("pre")
    r = sc.commit(pre, sc.tree(pre, {"base": b"b\n"}), [], 0, b"R\n")
    x = sc.commit(pre, sc.tree(pre, {"base": b"b\n", "x": b"x\n"}), [r], 1, b"X\n")
    s0 = sc.commit(pre, sc.tree(pre, {"base": b"b\n", "s0": b"s\n"}), [r], 2, b"S0\n")
    s1 = sc.commit(
        pre, sc.tree(pre, {"base": b"b\n", "s0": b"s\n", "s/k": b"k\n"}), [s0], 3, b"S1 key\n"
    )
    a0 = sc.commit(pre, sc.tree(pre, {"base": b"b\n", "a0": b"a\n"}), [r], 4, b"A0\n")
    a = sc.commit(pre, sc.tree(pre, {"base": b"b\n", "a0": b"a\n", "a": b"a\n"}), [a0], 5, b"A\n")
    everything = {"base": b"b\n", "a0": b"a\n", "a": b"a\n", "x": b"x\n", "s0": b"s\n"}
    octo = sc.commit(pre, sc.tree(pre, {**everything, "s/k": b"k\n"}), [a, x, s1], 6, b"Octopus\n")
    sc.ref(pre, "refs/heads/main", octo)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    assert check(pre, post, cmap, AUTO).ok

    parents = sc.git(post, "log", "-1", "--format=%P", "main").split()
    assert len(parents) == 3  # S1 was pruned; its image S0' is still the third parent
    third, a0_img = parents[2], sc.git(post, "rev-parse", "main^1^")
    dropped = edit_post_commit(
        sc,
        post,
        cmap,
        b"Octopus",
        lambda raw: raw.replace(b"parent " + third.encode() + b"\n", b""),
    )
    tips = sc.git(post, "rev-list", "main") + "\n" + third + "\n"
    sc.git(post, "commit-graph", "write", "--stdin-commits", stdin=tips.encode())
    graph = post / "objects" / "info" / "commit-graph"
    graph.chmod(0o644)
    _patch_commit_graph(graph, a0_img, third)
    # The forgery is live: plain git now believes S0' is an ancestor of A'.
    sc.git(post, "merge-base", "--is-ancestor", third, "main^1")

    v = check(pre, post, dropped, AUTO).violations[0]
    assert (v.kind, v.subject) == ("parent-dropped", "Octopus")


def test_grafts_in_a_worktrees_common_dir_are_refused(sc: Scratch) -> None:
    repo = sc.init("main-wt")
    sc.ref(repo, "refs/heads/main", sc.commit(repo, sc.tree(repo, {"a": b"0\n"}), [], 0, b"r\n"))
    wt = sc.root / "linked"
    sc.git(repo, "worktree", "add", "-q", "-b", "side", str(wt), "main")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "grafts").write_text("")
    with pytest.raises(BadInput, match="grafts"), Repo(wt, "post"):
        pass


# -- 2 and 3. encodings that are not character sets -----------------------------------------------


def one_commit_with_encoding(sc: Scratch, encoding: bytes, message: bytes) -> Path:
    pre = sc.init("pre")
    tree = sc.tree(pre, {"a": b"0\n", "s/k": b"k\n"})
    sc.ref(pre, "refs/heads/main", sc.commit(pre, tree, [], 0, message, b"encoding " + encoding))
    return pre


def test_a_python_only_codec_cannot_launder_a_message_edit(sc: Scratch) -> None:
    pre = one_commit_with_encoding(
        sc, b"unicode_escape\n", b"\\x4d\\x61\\x6c\\x6c\\x6f\\x72\\x79\n"
    )
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    assert check(pre, post, cmap, AUTO).ok  # honest: fast-export kept the header and the bytes
    forged = edit_post_commit(
        sc,
        post,
        cmap,
        b"encoding unicode_escape",
        lambda raw: raw.split(b"encoding unicode_escape\n")[0] + b"\nMallory\n",
    )
    with pytest.raises(Unclassifiable, match="unicode_escape"):
        check(pre, post, forged, AUTO)


@pytest.mark.parametrize("encoding", [b"undefined", b"punycode"])
def test_an_encoding_python_cannot_decode_does_not_crash(sc: Scratch, encoding: bytes) -> None:
    pre = one_commit_with_encoding(sc, encoding + b"\n", b"caf\xe9\n")
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    assert run_cli(sc, pre, post, cmap, AUTO) == Exit.PASS


# -- 4. replacement templates are validated when the filter is read -------------------------------


@pytest.mark.parametrize("rule", ["regex:(a)==>\\2", "regex:(a)==>\\g<nope>", "regex:a==>\\1"])
def test_a_bad_replacement_template_is_bad_input(rule: str) -> None:
    with pytest.raises(BadInput, match="invalid replacement"):
        parse_filter({"replace_text": [rule]})


def test_an_internal_error_is_unclassifiable_not_violation(
    sc: Scratch, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pre = one_commit_with_encoding(sc, b"UTF-8\n", b"x\n")
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")

    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(cli, "verify", boom)
    assert run_cli(sc, pre, post, cmap, AUTO) == Exit.UNCLASSIFIABLE
    assert "internal error" in capsys.readouterr().err


# -- 5. every object post needs must be present ---------------------------------------------------


def test_a_post_missing_a_blob_fails(sc: Scratch) -> None:
    pre = sc.init("pre")
    tree = sc.tree(pre, {"README": b"read me\n", "s/k": b"k\n"})
    sc.ref(pre, "refs/heads/main", sc.commit(pre, tree, [], 0, b"init\n"))
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    blob = sc.git(post, "rev-parse", "main:README")
    for pack in (post / "objects" / "pack").glob("*.pack"):  # loosen, then delete one blob
        data = pack.read_bytes()
        for f in pack.parent.glob(pack.stem + ".*"):
            f.unlink()
        subprocess.run(
            ["git", "-C", str(post), "unpack-objects", "-q"], input=data, env=sc.env, check=True
        )
    (post / "objects" / blob[:2] / blob[2:]).unlink()
    v = check(pre, post, cmap, AUTO).violations[0]
    assert v.kind == "object-missing"
    assert blob in v.detail


# -- 6. replace refs in post ----------------------------------------------------------------------


def secret_repo(sc: Scratch) -> Path:
    pre = sc.init("pre")
    c0 = sc.commit(pre, sc.tree(pre, {"a": b"0\n", "s/k": b"key\n"}), [], 0, b"root\n")
    c1 = sc.commit(pre, sc.tree(pre, {"a": b"1\n", "s/k": b"key\n"}), [c0], 1, b"next\n")
    sc.ref(pre, "refs/heads/main", c1)
    return pre


def test_a_replace_ref_in_post_that_brings_content_back_fails(sc: Scratch) -> None:
    pre = secret_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    head = sc.git(post, "rev-parse", "main")
    leak = sc.commit(post, sc.tree(post, {"a": b"1\n", "s/k": b"key\n"}), [], 1, b"next\n")
    sc.ref(post, f"refs/replace/{head}", leak)
    assert sc.git(post, "show", "main:s/k") == "key"  # git now shows the secret again
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.ref) == ("replace-ref", f"refs/replace/{head}")


def test_filter_repos_own_old_to_new_replace_refs_pass(sc: Scratch) -> None:
    pre = secret_repo(sc)
    post, cmap = sc.rewrite(
        pre, "post", "--replace-refs", "delete-and-add", "--invert-paths", "--path", "s/"
    )
    assert sc.git(post, "for-each-ref", "refs/replace/")  # filter-repo wrote them
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    assert sum(n.startswith("replace ref ") for n in report.notes) == 2


# -- 7. remove_globs is filter-repo's --path-glob -------------------------------------------------


@pytest.mark.parametrize("glob", ["vendor", "vendor/", "vend*"])
def test_a_glob_naming_a_directory_removes_everything_under_it(sc: Scratch, glob: str) -> None:
    pre = sc.init("pre")
    tree = sc.tree(pre, {"README": b"r\n", "vendor/lib/x.js": b"x\n", "vendorish": b"v\n"})
    sc.ref(pre, "refs/heads/main", sc.commit(pre, tree, [], 0, b"init\n"))
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path-glob", glob)
    report = check(pre, post, cmap, f"remove_globs = [{glob!r}]\n")
    assert report.ok, report.violations


def test_a_glob_does_not_remove_a_sibling_it_does_not_name(sc: Scratch) -> None:
    pre = sc.init("pre")
    tree = sc.tree(pre, {"README": b"r\n", "vendor/x.js": b"x\n", "vendorish": b"v\n"})
    sc.ref(pre, "refs/heads/main", sc.commit(pre, tree, [], 0, b"init\n"))
    # The rewrite removed vendorish too, which the glob "vendor" does not name.
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path-glob", "vendor*")
    v = check(pre, post, cmap, "remove_globs = ['vendor']\n").violations[0]
    assert (v.kind, v.path) == ("removed-undeclared", "vendorish")


# -- 8. an empty directory added in post ----------------------------------------------------------


def test_an_added_empty_directory_fails(sc: Scratch) -> None:
    pre = secret_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    empty = sc.git(post, "mktree", stdin=b"")
    listing = sc.git(post, "ls-tree", "main") + f"\n040000 tree {empty}\tUNDECLARED\n"
    tree = sc.git(post, "mktree", stdin=listing.encode())
    old_tree = sc.git(post, "rev-parse", "main^{tree}")
    edited = edit_post_commit(
        sc, post, cmap, b"next", lambda raw: raw.replace(old_tree.encode(), tree.encode())
    )
    v = check(pre, post, edited, AUTO).violations[0]
    assert (v.kind, v.path, v.subject) == ("added", "UNDECLARED", "next")


# -- lead: a detached HEAD in post ----------------------------------------------------------------


def test_a_detached_post_head_on_an_unchecked_commit_fails(sc: Scratch) -> None:
    pre = secret_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    leak = sc.commit(post, sc.tree(post, {"a": b"1\n", "s/k": b"key\n"}), [], 1, b"next\n")
    sc.git(post, "update-ref", "--no-deref", "HEAD", leak)
    # The payload is live: HEAD is what a clone checks out, and it shows the secret again.
    assert sc.git(post, "show", "HEAD:s/k") == "key"
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.ref) == ("ref-unmapped", "HEAD")
    assert "detached" in v.detail


def test_a_detached_post_head_on_a_pre_rewrite_commit_says_so(sc: Scratch) -> None:
    pre = secret_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    old = sc.git(pre, "rev-parse", "main")
    sc.git(post, "fetch", "-q", str(pre), "main")  # bring the pre-rewrite commit back into post
    sc.git(post, "update-ref", "--no-deref", "HEAD", old)
    v = check(pre, post, cmap, AUTO).violations[0]
    assert (v.kind, v.ref) == ("ref-unmapped", "HEAD")
    assert "pre-rewrite commit" in v.detail


def test_filter_repos_own_detached_head_passes(sc: Scratch) -> None:
    # filter-repo moves a detached HEAD to the image of the commit it was on.
    pre = secret_repo(sc)
    sc.git(pre, "update-ref", "--no-deref", "HEAD", sc.git(pre, "rev-parse", "main^"))
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    image = sc.git(post, "rev-parse", "main^")
    assert sc.git(post, "rev-parse", "HEAD") == image
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    assert any(n.startswith(f"HEAD is detached at {image[:12]}") for n in report.notes)


def test_a_symbolic_post_head_adds_no_check_and_no_note(sc: Scratch) -> None:
    pre = secret_repo(sc)
    post, cmap = sc.rewrite(pre, "post", "--invert-paths", "--path", "s/")
    report = check(pre, post, cmap, AUTO)
    assert report.ok, report.violations
    assert not any("HEAD" in n for n in report.notes)
