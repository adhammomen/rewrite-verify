"""The declared filter (DESIGN.md §1.2): parsing, and the path/blob/message transforms it implies.

Path matching and blob replacement reproduce git filter-repo 2.47.0's own semantics
(``filename_matches``, ``fnmatch`` on bytes, ``--replace-text`` parsing and application order),
because the question is "did the rewrite do what this declaration means to filter-repo".
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from rewrite_verify.exitcodes import BadInput

DEFAULT_REPLACEMENT = b"***REMOVED***"
BINARY_SNIFF_BYTES = 8192

PruneEmpty = Literal["auto", "never"]

_TOP_KEYS = {
    "remove_paths",
    "remove_globs",
    "replace_text",
    "strip_message_lines",
    "identity",
    "options",
}
_OPTION_KEYS = {
    "prune_empty",
    "allow_message_whitespace",
    "allow_signature_drop",
    "preserve_commit_encoding",
}
_IDENT = re.compile(rb"^(?P<name>[^<>\n]*) <(?P<email>[^<>\n]*)>$")


@dataclass(frozen=True)
class Identity:
    name: bytes
    email: bytes


@dataclass(frozen=True)
class Options:
    prune_empty: PruneEmpty = "auto"
    allow_message_whitespace: bool = False
    allow_signature_drop: bool = False
    preserve_commit_encoding: bool = False


@dataclass(frozen=True)
class Filter:
    remove_paths: tuple[bytes, ...] = ()
    remove_globs: tuple[bytes, ...] = ()
    replace_literals: tuple[tuple[bytes, bytes], ...] = ()
    replace_regexes: tuple[tuple[re.Pattern[bytes], bytes], ...] = ()
    strip_message_lines: re.Pattern[bytes] | None = None
    identities: dict[Identity, Identity] = field(default_factory=dict)
    options: Options = Options()

    # -- transforms -------------------------------------------------------------------------

    def removes(self, path: bytes) -> bool:
        """True if the declared filter removes ``path`` (a full path, no leading slash)."""
        for exp in self.remove_paths:
            if _filename_matches(exp, path):
                return True
        return any(fnmatch.fnmatchcase(path, glob) for glob in self._globs)

    @property
    def _globs(self) -> tuple[bytes, ...]:
        # filter-repo's --path-glob G also adds G + "/*" (G + "*" if G ends in "/") unless G
        # already ends in "*", so a glob naming a directory removes everything under it.
        out: list[bytes] = []
        for g in self.remove_globs:
            out.append(g)
            if not g.endswith(b"*"):
                out.append(g + (b"*" if g.endswith(b"/") else b"/*"))
        return tuple(out)

    @property
    def rewrites_blobs(self) -> bool:
        return bool(self.replace_literals or self.replace_regexes)

    def replace(self, data: bytes) -> bytes:
        """The blob as filter-repo's ``--replace-text`` would leave it."""
        if not self.rewrites_blobs or b"\0" in data[:BINARY_SNIFF_BYTES]:
            return data
        for literal, replacement in self.replace_literals:
            data = data.replace(literal, replacement)
        for regex, replacement in self.replace_regexes:
            data = regex.sub(replacement, data)
        return data

    def map_identity(self, ident: Identity) -> Identity:
        return self.identities.get(ident, ident)


def _filename_matches(exp: bytes, path: bytes) -> bool:
    # filter-repo's filename_matches: exact path, or a leading directory with or without "/".
    if exp == b"":
        return True
    n = len(exp)
    return path.startswith(exp) and (exp[-1:] == b"/" or len(path) == n or path[n : n + 1] == b"/")


def _glob_to_regex(glob: bytes, where: str) -> bytes:
    # filter-repo's glob_to_regex: fnmatch.translate with the end anchor removed, so a glob rule
    # in --replace-text matches anywhere in the blob. An unrecognised translation shape is refused
    # rather than guessed at.
    regex = fnmatch.translate(glob.decode("utf-8"))
    if regex.endswith(r"\Z(?ms)"):
        regex = regex[:-7]
    elif regex.startswith("(?s:") and regex.endswith(r")\Z"):
        regex = regex[4:-3]
    else:
        raise BadInput(f"{where}: cannot translate glob {glob!r} the way filter-repo does")
    return regex.encode("utf-8")


def _parse_replace_line(
    line: bytes, where: str
) -> tuple[Literal["literal", "regex"], bytes | re.Pattern[bytes], bytes] | None:
    replacement = DEFAULT_REPLACEMENT
    if b"==>" in line:
        line, replacement = line.rsplit(b"==>", 1)
    regex: bytes | None = None
    if line.startswith(b"regex:"):
        regex = line[6:]
    elif line.startswith(b"glob:"):
        regex = _glob_to_regex(line[5:], where)
    if regex:
        try:
            pattern = re.compile(regex)
        except re.error as exc:
            raise BadInput(f"{where}: invalid regex {regex!r}: {exc}") from exc
        try:
            pattern.sub(replacement, b"")  # compiles the template: bad group references fail here
        except (re.error, IndexError) as exc:
            raise BadInput(f"{where}: invalid replacement {replacement!r}: {exc}") from exc
        return ("regex", pattern, replacement)
    if line.startswith(b"literal:"):
        line = line[8:]
    if not line:
        return None  # filter-repo skips blank literal lines
    return ("literal", line, replacement)


def _str_list(raw: dict[str, Any], key: str, where: str) -> list[str]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise BadInput(f"{where}: '{key}' must be a list of strings")
    return value


def _identity(text: object, where: str) -> Identity:
    if not isinstance(text, str):
        raise BadInput(f"{where}: identity must be a string 'Name <email>'")
    m = _IDENT.match(text.encode("utf-8"))
    if not m:
        raise BadInput(f"{where}: {text!r} is not 'Name <email>'")
    return Identity(name=m["name"], email=m["email"])


def parse_filter(raw: dict[str, Any], *, source: str = "filter") -> Filter:
    unknown = set(raw) - _TOP_KEYS
    if unknown:
        raise BadInput(f"{source}: unknown key(s) {sorted(unknown)}")

    remove_paths = tuple(p.encode("utf-8") for p in _str_list(raw, "remove_paths", source))
    for p in remove_paths:
        if p == b"" or p.startswith(b"/"):
            raise BadInput(f"{source}: remove_paths entry {p!r} must be a relative, non-empty path")
    remove_globs = tuple(g.encode("utf-8") for g in _str_list(raw, "remove_globs", source))

    literals: list[tuple[bytes, bytes]] = []
    regexes: list[tuple[re.Pattern[bytes], bytes]] = []
    for i, line in enumerate(_str_list(raw, "replace_text", source)):
        parsed = _parse_replace_line(line.encode("utf-8"), f"{source}: replace_text[{i}]")
        if parsed is None:
            continue
        kind, pattern, replacement = parsed
        if kind == "literal":
            assert isinstance(pattern, bytes)
            literals.append((pattern, replacement))
        else:
            assert isinstance(pattern, re.Pattern)
            regexes.append((pattern, replacement))

    strip: re.Pattern[bytes] | None = None
    if "strip_message_lines" in raw:
        text = raw["strip_message_lines"]
        if not isinstance(text, str) or not text:
            raise BadInput(f"{source}: 'strip_message_lines' must be a non-empty regex string")
        try:
            strip = re.compile(text.encode("utf-8"))
        except re.error as exc:
            raise BadInput(f"{source}: invalid strip_message_lines regex: {exc}") from exc

    identities: dict[Identity, Identity] = {}
    ident_raw = raw.get("identity", [])
    if not isinstance(ident_raw, list):
        raise BadInput(f"{source}: 'identity' must be an array of tables ([[identity]])")
    for i, entry in enumerate(ident_raw):
        where = f"{source}: identity[{i}]"
        if not isinstance(entry, dict) or set(entry) != {"from", "to"}:
            raise BadInput(f"{where}: needs exactly the keys 'from' and 'to'")
        src = _identity(entry["from"], where)
        if src in identities:
            raise BadInput(f"{where}: {entry['from']!r} is mapped twice")
        identities[src] = _identity(entry["to"], where)

    opts_raw = raw.get("options", {})
    if not isinstance(opts_raw, dict):
        raise BadInput(f"{source}: 'options' must be a table")
    unknown_opts = set(opts_raw) - _OPTION_KEYS
    if unknown_opts:
        raise BadInput(f"{source}: unknown option(s) {sorted(unknown_opts)}")
    prune = opts_raw.get("prune_empty", "auto")
    if prune not in ("auto", "never"):
        raise BadInput(f"{source}: options.prune_empty must be 'auto' or 'never'")
    bools: dict[str, bool] = {}
    for key in ("allow_message_whitespace", "allow_signature_drop", "preserve_commit_encoding"):
        value = opts_raw.get(key, False)
        if not isinstance(value, bool):
            raise BadInput(f"{source}: options.{key} must be true or false")
        bools[key] = value
    options = Options(prune_empty=prune, **bools)

    flt = Filter(
        remove_paths=remove_paths,
        remove_globs=remove_globs,
        replace_literals=tuple(literals),
        replace_regexes=tuple(regexes),
        strip_message_lines=strip,
        identities=identities,
        options=options,
    )
    if not (remove_paths or remove_globs or flt.rewrites_blobs or strip or identities):
        raise BadInput(
            f"{source}: the filter declares nothing; to check that nothing changed, compare "
            "`git rev-parse` of both repositories instead"
        )
    return flt


def read_filter(path: Path) -> Filter:
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BadInput(f"{path}: cannot read filter: {exc}") from exc
    return parse_filter(raw, source=str(path))
