"""Words about how the repository was built stay off its public surfaces.

The README, DESIGN, the reviews, the source, the tests and the tools describe the
engineering. The maintainer notes are not part of the published tree and are excluded.

The scan covers the files git tracks, so a virtual environment, a build directory or a
cache is never read whatever it is called. Outside a git checkout (an unpacked sdist, a
copied tree) it walks the directory instead and skips every ``site-packages`` directory
and every directory holding a ``pyvenv.cfg``.

The guarded words are stored only as SHA-256 digests, so this file does not spell them.
A line is lowercased and split into words, digit runs and single punctuation marks,
every digit run is read as ``0``, and each run of one to three consecutive tokens,
joined by single spaces, is hashed and looked up. Hex tokens of seven to forty characters
are also hashed whole, which catches the ids of commits that a single-commit publication
cannot contain. The maintainer notes are recognised by the digest of their lowercased
file name, digits read the same way.
"""

from __future__ import annotations

import base64
import hashlib
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

GUARDED = frozenset(
    {
        "013d426819a5cd93d518009f3053258614768e890d62662beab80f5602879d38",
        "029885843950156ecc6c9d50e766800eec8670412c411b04414bf86bdeb95abf",
        "0eac387649ed731c6fa3b9f92bee8919a01f0845013f7edd5c8f8ffb717bada5",
        "1dc455eb39e2845d0bc839accc5a45b9a9e02bb9ac99c6b9a4a068977489880e",
        "1dc80235e83d9ccfe60949ca93d0664c11273d20a51db4666de3e87d27320c34",
        "30f70ea187c4d53001caf1fd2431b9cbf6852daf454b46c89eee9884569afe7c",
        "39af1188d0b37515a486ec33e3ed6bea835782fd67ef890207dcc09b14834de1",
        "5b1ea1f90e99e13a5ad2a81b47ef43daa5138dace8b582a9c75881d3dcb4012a",
        "5ff5dae4e872c96ad8458168564878a372e8315f0e1ce996b7840da1f4a4b14d",
        "766984057115eea77cb0ec956539f24d717f4e6b5a07380abff34173830e9932",
        "79ea85ca6924449034e6c02282aac8985805c817ebdd2125631c49f036a912d4",
        "84bdb1e1af776747e2ac02f85634a3d087ae587468a03cdc3fdf91dc35d58a38",
        "8f383ccddc6f17eb57a96c711523e4a8072d8e791b4a773ea0153e0d993d03e1",
        "aa82c33012cb406130158c841ae4f553ab23f6209852fe2aa7464e0b29970c9e",
        "afbe2109460dfab3b3b77429a75f76e44ae2204c1147e005339157ddc8a7774d",
        "c18edc685e15bef7fb49700ea5ac09ef374d4051438ed18609fef23fcc77abc0",
        "c2098346fc764cc8f6c8fc8d9fbbcd315aae928431495d7a5b8b9362c42c2714",
        "cf11dac28d4094762af52a60df9674a9672b088886209d8086a5e060f6acb512",
        "e09fa66ef1f73cdeafaa683e431502eb3c87d4f3f26f0106968c7f27f6fe4fb1",
        "e5c6d057d8783a09405db39ec8e019fc8cd51145f1e57102eb329ac9e6b4d232",
        "ebc92e0ac872eb1715387f65372f0cca569a44c0e451ea4655471f836a12bcd7",
        "f3c0bfb9c2c8ee1156b86774d244893368ce97638d19374eee22487f37825cc4",
    }
)
GUARDED_HEX = frozenset(
    {
        "960743135f6eaa8717c4d8e686c2ef7fbb9789d25730e8b57a8c80c6aed0b8fd",
        "c19d4536a0d81ef74adca6714e7fc900b8399dc936555895557088dd2fbdfed8",
    }
)
MAINTAINER_NOTES = frozenset(
    {
        "12680dc716b00eb0b8bfebcc6c0395eb6b06194c1566489d626dcd0b9a229a0c",
        "22c2a3755137d3855db905740872b5b57673166f657825f7b3b97046867d51e0",
        "f6cb9096baeabb8ff6e62ee907fe8f0fef676aa5eea812e34f600e0986b5df47",
    }
)
# Positive controls, base64 so they are not readable here either: one per guarded digest.
PLANTED = (
    "YSBob3N0aWxlIHJlYWRlcg==",
    "cGhhc2UgMyBvZiB0aGUgYnVpbGQ=",
    "UGhhc2UtMyBlZGdlIGNhc2Vz",
    "b24gdGhlIGF1ZGl0IGhvc3Q=",
    "dGhlIGhlYWRtYXN0ZXI=",
    "dGhlIHNlY29uZCBpdGVyYXRpb24=",
    "d2hhdCB0aGUgbG9vcCBkaWQ=",
    "UnVuIDEyIGZvdW5kIGl0",
    "UnVuLTE0",
    "VEFHLTMgcnVsaW5n",
    "dGhlIGZvdW5kZXIgcmV2aWV3",
    "Rk9VTkRFUi1SRVZJRVcubWQ=",
    "c2VlIFBST0dSRVNTLm1k",
    "UkVWSUVXLUZBQkxFLTUuMS5tZA==",
    "YSBmcmVzaC1jb250ZXh0IHJlYWQ=",
    "YSBmcmVzaCBjb250ZXh0IHJlYWQ=",
    "ZmluYWwteWVhciBzdHVkZW50",
    "ZmluYWwgeWVhciBzdHVkZW50",
    "ZGV2QG9yZGl1bS5vcmc=",
    "YSBmaXggcGFzcw==",
    "Zml4ZXMsIHNhbWUgcGFzcw==",
    "aW4gdGhpcyBwYXNz",
)
PLANTED_HEX = (
    "YXQgMGNhMWRkYywgdGhlIGNvbW1pdA==",
    "YW4gZWFybGllciByb3VuZCAoYXQgMTUwNTQ3Nik=",
)
# The maintainer notes' file names, base64 for the same reason: the progress log, the rulings
# log and the independent-review log. The published tree carries none of them.
NOTE_NAMES = (
    "UFJPR1JFU1MubWQ=",
    "Rk9VTkRFUi1SRVZJRVcubWQ=",
    "UkVWSUVXLUZBQkxFLTUuMS5tZA==",
)
SKIPPED_DIRS = frozenset(
    {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis"}
    | {".cache", "build", "dist", "site-packages"}
)
TEXT_SUFFIXES = frozenset({".py", ".md", ".toml", ".yml", ".yaml", ".json", ".txt", ".cfg"})
_TOKEN = re.compile(r"[a-z]+|[0-9]+|[^a-z0-9\s]")
_HEX = re.compile(r"\b[0-9a-f]{7,40}\b")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def guarded_hits(line: str) -> list[str]:
    """The token runs and hex tokens of ``line`` whose digest is guarded, canonically."""
    lowered = line.lower()
    tokens = ["0" if t.isdigit() else t for t in _TOKEN.findall(lowered)]
    hits = []
    for n in (1, 2, 3):
        for i in range(len(tokens) - n + 1):
            run = " ".join(tokens[i : i + n])
            if _digest(run) in GUARDED:
                hits.append(run)
    hits.extend(h for h in _HEX.findall(lowered) if _digest(h) in GUARDED_HEX)
    return hits


def _name_digest(name: str) -> str:
    return _digest(re.sub(r"[0-9]+", "0", name.lower()))


def is_maintainer_note(path: Path) -> bool:
    return _name_digest(path.name) in MAINTAINER_NOTES


def _candidates(root: Path) -> list[Path]:
    """Tracked files in a git checkout; otherwise a walk that skips environments."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        proc = None
    if proc is not None and proc.returncode == 0:
        names = proc.stdout.decode("utf-8").split("\0")
        return sorted(root / name for name in names if name)
    environments = {cfg.parent for cfg in root.rglob("pyvenv.cfg")}
    out = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIPPED_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        if any(env == path or env in path.parents for env in environments):
            continue
        out.append(path)
    return out


def public_files(root: Path = ROOT) -> list[Path]:
    out = []
    for path in _candidates(root):
        if not path.is_file() or is_maintainer_note(path):
            continue
        if path.suffix in TEXT_SUFFIXES or path.name == "LICENSE":
            out.append(path)
    return out


def test_the_scan_covers_the_public_surfaces() -> None:
    scanned = {p.relative_to(ROOT).as_posix() for p in public_files()}
    expected = {
        "README.md",
        "DESIGN.md",
        "SURVEY.md",
        "LICENSE",
        "pyproject.toml",
        ".github/workflows/ci.yml",
        "bench/result.json",
        "src/rewrite_verify/cli.py",
        "review/security-review.md",
        "review/clean-clone-audit.md",
        "tests/test_review_regressions.py",
        "tests/fixtures/scratch.py",
        "tools/bench.py",
        "tests/test_public_text.py",
    }
    assert expected <= scanned
    assert not any(is_maintainer_note(ROOT / name) for name in scanned)
    assert not any(".venv" in Path(name).parts for name in scanned)


def test_the_maintainer_notes_are_recognised_by_name() -> None:
    # Recognition is by name alone, so the control does not need the notes on disk: it holds in
    # a checkout that carries them and in the published tree, which does not.
    names = [base64.b64decode(encoded).decode("utf-8") for encoded in NOTE_NAMES]
    for name in names:
        assert is_maintainer_note(Path(name)), name
        assert is_maintainer_note(ROOT / name.lower()), name
    assert {_name_digest(name) for name in names} == MAINTAINER_NOTES
    assert not is_maintainer_note(ROOT / "README.md")
    assert not is_maintainer_note(ROOT / "review" / "security-review.md")
    assert not is_maintainer_note(ROOT / "tests" / "test_public_text.py")


def test_every_guarded_digest_has_a_planted_line_that_it_catches() -> None:
    caught: set[str] = set()
    for encoded in PLANTED + PLANTED_HEX:
        line = base64.b64decode(encoded).decode("utf-8")
        hits = guarded_hits(line)
        assert hits, line
        caught |= {_digest(h) for h in hits}
    assert caught == GUARDED | GUARDED_HEX
    # Ordinary engineering text, including the verdict word and real object ids, is not caught.
    clean = (
        "PASS: 7 commits checked (1 pruned as empty), 4 refs; an honest filter-repo run",
        "  commit  374f73b2296236f2b03df4d63a217635d546cfef"
        " -> 5229a94de583fc90cee06ec1659caf0cc5c4f6a8",
        "author Ada Example <ada@example.invalid> 1700000000 +0000",
    )
    for line in clean:
        assert not guarded_hits(line), line


def _plant(path: Path, encoded: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(base64.b64decode(encoded).decode("utf-8") + "\n", encoding="utf-8")


def test_the_walk_outside_git_skips_any_virtual_environment(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("clean\n", encoding="utf-8")
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    _plant(tmp_path / "venv" / "lib" / "helper.py", PLANTED[0])
    _plant(tmp_path / "env2" / "lib" / "site-packages" / "pkg" / "x.py", PLANTED[0])
    _plant(tmp_path / "src" / "leak.py", PLANTED[0])
    found = {p.relative_to(tmp_path).as_posix() for p in public_files(tmp_path)}
    assert found == {"README.md", "src/leak.py"}


def test_inside_git_only_tracked_files_are_scanned(tmp_path: Path) -> None:
    try:
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.fail("git is needed to test the tracked-files scan")
    (tmp_path / "README.md").write_text("clean\n", encoding="utf-8")
    _plant(tmp_path / "venv" / "lib" / "helper.py", PLANTED[0])  # no pyvenv.cfg: still skipped
    subprocess.run(["git", "-C", str(tmp_path), "add", "README.md"], check=True)
    found = {p.relative_to(tmp_path).as_posix() for p in public_files(tmp_path)}
    assert found == {"README.md"}


def test_no_build_process_vocabulary_on_public_surfaces() -> None:
    hits: list[str] = []
    for path in public_files():
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            hits.extend(f"{path.relative_to(ROOT)}:{lineno}: {h!r}" for h in guarded_hits(line))
    assert hits == []
