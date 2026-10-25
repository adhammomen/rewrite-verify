from __future__ import annotations

import re
from typing import Any

import git_filter_repo  # type: ignore[import-untyped]
import pytest

from rewrite_verify.exitcodes import BadInput
from rewrite_verify.filterspec import Identity, parse_filter


def test_path_matching_follows_filter_repo() -> None:
    f = parse_filter({"remove_paths": ["secrets", "docs/a.md"]})
    assert f.removes(b"secrets")
    assert f.removes(b"secrets/key.pem")
    assert not f.removes(b"secrets.txt")
    assert f.removes(b"docs/a.md")
    assert not f.removes(b"docs/a.mdx")
    g = parse_filter({"remove_paths": ["secrets/"]})
    assert g.removes(b"secrets/deep/key.pem")
    assert not g.removes(b"secrets")  # trailer "/" means directory only


def test_glob_crosses_slash_like_fnmatch() -> None:
    f = parse_filter({"remove_globs": ["*.pem"]})
    assert f.removes(b"a/b/c.pem")
    assert not f.removes(b"c.pem.txt")


def test_replace_order_default_and_binary() -> None:
    f = parse_filter({"replace_text": ["regex:x+==>Y", "xx==>Q", "secret"]})
    # literals first, in order, then regexes: "xxx" -> "Qx" -> "QY"
    assert f.replace(b"xxx") == b"QY"
    assert f.replace(b"my secret") == b"my ***REMOVED***"
    assert f.replace(b"\0secret") == b"\0secret"  # binary: untouched


@pytest.mark.parametrize("glob", ["*.pem", "AKIA??", "[ab]c", "a*b?c"])
def test_glob_rule_translation_matches_filter_repo(glob: str) -> None:
    f = parse_filter({"replace_text": [f"glob:{glob}==>R"]})
    ours = f.replace_regexes[0][0].pattern
    assert ours == git_filter_repo.glob_to_regex(glob.encode())


def test_identity_and_options() -> None:
    f = parse_filter(
        {
            "strip_message_lines": "^Signed-off-by: .*$",
            "identity": [{"from": "Old <o@x.invalid>", "to": "New <n@x.invalid>"}],
            "options": {"prune_empty": "never", "allow_signature_drop": True},
        }
    )
    assert f.map_identity(Identity(b"Old", b"o@x.invalid")) == Identity(b"New", b"n@x.invalid")
    assert f.map_identity(Identity(b"Other", b"z@x.invalid")) == Identity(b"Other", b"z@x.invalid")
    assert f.options.prune_empty == "never"
    assert f.options.allow_signature_drop
    assert not f.options.allow_message_whitespace
    assert isinstance(f.strip_message_lines, re.Pattern)


@pytest.mark.parametrize(
    ("raw", "needle"),
    [
        ({}, "declares nothing"),
        ({"remove_path": ["x"]}, "unknown key"),
        ({"remove_paths": "x"}, "list of strings"),
        ({"remove_paths": ["/abs"]}, "relative"),
        ({"replace_text": ["regex:(==>x"]}, "invalid regex"),
        ({"strip_message_lines": "("}, "invalid"),
        ({"strip_message_lines": ""}, "non-empty"),
        ({"remove_paths": ["x"], "options": {"prune_empty": "always"}}, "prune_empty"),
        ({"remove_paths": ["x"], "options": {"allow_signature_drop": "yes"}}, "true or false"),
        ({"remove_paths": ["x"], "options": {"strict": True}}, "unknown option"),
        ({"identity": [{"from": "no email", "to": "A <a@b>"}]}, "Name <email>"),
        ({"identity": [{"from": "A <a@b>"}]}, "exactly the keys"),
        (
            {
                "identity": [
                    {"from": "A <a@b>", "to": "B <b@b>"},
                    {"from": "A <a@b>", "to": "C <c@c>"},
                ]
            },
            "mapped twice",
        ),
    ],
)
def test_rejects_bad_filters(raw: dict[str, Any], needle: str) -> None:
    with pytest.raises(BadInput, match=needle):
        parse_filter(raw)
