"""Parsers for raw commit, tag and tree objects. Anything outside the known shape is refused."""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass

from rewrite_verify.exitcodes import Unclassifiable
from rewrite_verify.filterspec import Identity

_SIGNATURE_HEADERS = frozenset({b"gpgsig", b"gpgsig-sha256", b"mergetag"})
_COMMIT_HEADERS = frozenset({b"tree", b"parent", b"author", b"committer", b"encoding"})
_PERSON = re.compile(rb"^(?P<name>[^<>\n]*) <(?P<email>[^<>\n]*)> (?P<ts>-?\d+) (?P<tz>[+-]\d{4})$")
# Lines git treats as the start of a signature appended to a tag message.
_TAG_SIG_STARTS = (
    b"-----BEGIN PGP SIGNATURE-----\n",
    b"-----BEGIN PGP MESSAGE-----\n",
    b"-----BEGIN SSH SIGNATURE-----\n",
    b"-----BEGIN SIGNED MESSAGE-----\n",
)

TREE_MODE = 0o40000
LINK_MODE = 0o120000
GITLINK_MODE = 0o160000


@dataclass(frozen=True)
class Person:
    ident: Identity
    timestamp: bytes
    tz: bytes

    def show(self) -> str:
        return (
            f"{self.ident.name.decode('utf-8', 'replace')} "
            f"<{self.ident.email.decode('utf-8', 'replace')}> "
            f"{self.timestamp.decode()} {self.tz.decode()}"
        )


@dataclass(frozen=True)
class Commit:
    oid: str
    tree: str
    parents: tuple[str, ...]
    author: Person
    committer: Person
    encoding: bytes | None
    signatures: tuple[bytes, ...]  # header names of gpgsig / gpgsig-sha256 / mergetag entries
    message: bytes

    @property
    def subject(self) -> str:
        line = self.message.split(b"\n", 1)[0]
        try:
            return line.decode(self.encoding.decode("ascii") if self.encoding else "utf-8")
        except (LookupError, UnicodeError):
            return line.decode("utf-8", "replace")


@dataclass(frozen=True)
class Tag:
    oid: str
    target: str
    target_type: bytes
    name: bytes
    tagger: Person | None
    message: bytes  # with any appended signature removed
    signed: bool


@dataclass(frozen=True)
class Entry:
    mode: int
    raw_mode: bytes
    oid: str

    @property
    def is_tree(self) -> bool:
        return self.mode == TREE_MODE


def _person(value: bytes, where: str) -> Person:
    m = _PERSON.match(value)
    if not m:
        raise Unclassifiable(f"{where}: cannot parse identity line {value!r}")
    return Person(Identity(m["name"], m["email"]), m["ts"], m["tz"])


def _split_headers(data: bytes, where: str) -> tuple[list[tuple[bytes, bytes]], bytes]:
    head, sep, message = data.partition(b"\n\n")
    if not sep:
        # A message-less object ends right after its headers.
        head, message = data.rstrip(b"\n"), b""
    headers: list[tuple[bytes, bytes]] = []
    for line in head.split(b"\n"):
        if line.startswith(b" "):
            if not headers:
                raise Unclassifiable(f"{where}: continuation line before any header")
            key, value = headers[-1]
            headers[-1] = (key, value + b"\n" + line[1:])
            continue
        key, space, value = line.partition(b" ")
        if not space:
            raise Unclassifiable(f"{where}: malformed header line {line!r}")
        headers.append((key, value))
    return headers, message


def parse_commit(oid: str, data: bytes, width: int) -> Commit:
    where = f"commit {oid}"
    headers, message = _split_headers(data, where)
    tree: str | None = None
    parents: list[str] = []
    author: Person | None = None
    committer: Person | None = None
    encoding: bytes | None = None
    sigs: list[bytes] = []
    for key, value in headers:
        if key in _SIGNATURE_HEADERS:
            sigs.append(key)
            continue
        if key not in _COMMIT_HEADERS:
            raise Unclassifiable(f"{where}: unknown commit header {key!r}")
        if key in (b"tree", b"parent"):
            text = value.decode("ascii", "replace")
            if len(text) != width or not all(c in "0123456789abcdef" for c in text):
                raise Unclassifiable(f"{where}: bad {key.decode()} id {value!r}")
            if key == b"tree":
                if tree is not None:
                    raise Unclassifiable(f"{where}: two tree headers")
                tree = text
            else:
                parents.append(text)
        elif key == b"author":
            if author is not None:
                raise Unclassifiable(f"{where}: two author headers")
            author = _person(value, where)
        elif key == b"committer":
            if committer is not None:
                raise Unclassifiable(f"{where}: two committer headers")
            committer = _person(value, where)
        else:
            if encoding is not None:
                raise Unclassifiable(f"{where}: two encoding headers")
            encoding = value
    if tree is None or author is None or committer is None:
        raise Unclassifiable(f"{where}: missing tree, author or committer header")
    return Commit(oid, tree, tuple(parents), author, committer, encoding, tuple(sigs), message)


def split_tag_signature(message: bytes) -> tuple[bytes, bool]:
    """Remove a signature appended to a tag message, as git's ``parse_signature`` finds it."""
    cut = -1
    pos = 0
    while pos < len(message):
        if message.startswith(_TAG_SIG_STARTS, pos) and (cut < 0 or pos > cut):
            cut = pos
        nl = message.find(b"\n", pos)
        if nl < 0:
            break
        pos = nl + 1
    if cut < 0:
        return message, False
    return message[:cut], True


def parse_tag(oid: str, data: bytes) -> Tag:
    where = f"tag {oid}"
    headers, message = _split_headers(data, where)
    fields: dict[bytes, bytes] = {}
    for key, value in headers:
        if key not in (b"object", b"type", b"tag", b"tagger") or key in fields:
            raise Unclassifiable(f"{where}: unexpected or repeated tag header {key!r}")
        fields[key] = value
    if not {b"object", b"type", b"tag"} <= set(fields):
        raise Unclassifiable(f"{where}: missing object, type or tag header")
    tagger = _person(fields[b"tagger"], where) if b"tagger" in fields else None
    body, signed = split_tag_signature(message)
    return Tag(
        oid,
        fields[b"object"].decode("ascii", "replace"),
        fields[b"type"],
        fields[b"tag"],
        tagger,
        body,
        signed,
    )


def parse_tree(oid: str, data: bytes, width: int) -> dict[bytes, Entry]:
    raw_len = width // 2
    entries: dict[bytes, Entry] = {}
    pos = 0
    while pos < len(data):
        sp = data.find(b" ", pos)
        nul = data.find(b"\0", sp + 1)
        if sp < 0 or nul < 0 or nul + 1 + raw_len > len(data):
            raise Unclassifiable(f"tree {oid}: truncated entry at byte {pos}")
        raw_mode = data[pos:sp]
        name = data[sp + 1 : nul]
        try:
            mode = int(raw_mode, 8)
        except ValueError as exc:
            raise Unclassifiable(f"tree {oid}: bad mode {raw_mode!r}") from exc
        if not name or b"/" in name or name in entries:
            raise Unclassifiable(f"tree {oid}: bad or duplicate entry name {name!r}")
        entries[name] = Entry(mode, raw_mode, data[nul + 1 : nul + 1 + raw_len].hex())
        pos = nul + 1 + raw_len
    return entries


def canonical_order(entries: dict[bytes, Entry]) -> bool:
    """True if the entries (in the order the tree lists them) are in git's tree order.

    git sorts tree entries by name, comparing a directory as if its name ended in ``/``.
    """
    keys = [name + b"/" if e.is_tree else name for name, e in entries.items()]
    return all(x < y for x, y in itertools.pairwise(keys))


def canonical_mode(mode: int, where: str) -> int:
    """The mode ``git fast-import`` writes for ``mode`` (git's ``canon_mode``)."""
    kind = mode & 0o170000
    if kind == 0o100000:
        return 0o100755 if mode & 0o100 else 0o100644
    if kind in (TREE_MODE, LINK_MODE, GITLINK_MODE):
        return kind
    raise Unclassifiable(f"{where}: tree entry mode {mode:o} has no rule")
