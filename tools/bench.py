"""Wall time of the verifier on synthetic repositories of 1,250, 2,500 and 5,000 commits.

Each repository is written with ``git fast-import`` (fixed identities and dates, a merge every
250 commits, a secrets-only commit every 10th, a password every 7th, a trailer every 3rd), then
rewritten by a real ``git filter-repo`` run that does exactly what ``FILTER`` declares. Only the
verifier is timed (median of three runs, in-process, after one warm-up).

    python tools/bench.py            # measure, write bench/result.json
    python tools/bench.py --check    # measure again; fail unless it still PASSes, the counts are
                                     # equal, the time is within 3x of the record, and README.md
                                     # quotes the recorded figures
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(HERE / "src"), str(HERE / "tests")]

from fixtures.make_fixtures import _filter_repo, git_env  # noqa: E402
from rewrite_verify.commitmap import read_commit_map  # noqa: E402
from rewrite_verify.engine import verify  # noqa: E402
from rewrite_verify.filterspec import parse_filter  # noqa: E402

SIZES = (1250, 2500, 5000)
RESULT = HERE / "bench" / "result.json"
README = HERE / "README.md"
FILTER = """\
remove_paths = ["secrets/"]
replace_text = ["hunter2==>REDACTED"]
strip_message_lines = '^Co-Authored-By: .*$'
[options]
prune_empty = "auto"
"""
CALLBACK = r"""
import re
lines = message.split(b"\n")
kept = [l for l in lines if not re.fullmatch(rb"^Co-Authored-By: .*$", l)]
if len(kept) != len(lines):
    message = b"\n".join(kept).rstrip(b"\n") + b"\n"
return message
"""


def _data(payload: bytes) -> bytes:
    return b"data %d\n" % len(payload) + payload + b"\n"


def stream(n_commits: int) -> bytes:
    """A fast-import stream of ``n_commits`` commits on main (merges count as commits)."""
    out: list[bytes] = []
    ident = b"Bench Example <bench@example.invalid>"
    mark = 0
    main_tip = 0
    made = 0
    i = 0
    while made < n_commits:
        i += 1
        when = 1_700_000_000 + i * 60
        side = i % 250 == 0 and main_tip and made + 2 <= n_commits
        if side:
            # A one-commit side branch off main, merged back with --no-ff.
            mark += 1
            out.append(b"commit refs/heads/side\nmark :%d\n" % mark)
            out.append(b"author %s %d +0000\ncommitter %s %d +0000\n" % (ident, when, ident, when))
            out.append(_data(b"side %d\n" % i) + b"from :%d\n" % main_tip)
            out.append(b"M 100644 inline side/s%d.txt\n" % (i % 20) + _data(b"side %d\n" % i))
            side_mark = mark
            made += 1
        mark += 1
        msg = b"commit %d\n\nBody.\n" % i
        if i % 3 == 0:
            msg += b"\nCo-Authored-By: Helper <helper@example.invalid>\n"
        out.append(b"commit refs/heads/main\nmark :%d\n" % mark)
        out.append(b"author %s %d +0000\ncommitter %s %d +0000\n" % (ident, when, ident, when))
        out.append(_data(msg))
        if main_tip:
            out.append(b"from :%d\n" % main_tip)
        if side:
            out.append(b"merge :%d\n" % side_mark)
        if i % 10 == 0:
            out.append(b"M 100644 inline secrets/k%d.pem\n" % (i % 5) + _data(b"key %d\n" % i))
        else:
            out.append(b"M 100644 inline src/f%d.txt\n" % (i % 50) + _data(b"v %d\n" % i))
            out.append(b"M 100644 inline docs/d%d.md\n" % (i % 7) + _data(b"doc %d\n" % i))
            if i % 7 == 0:
                cfg = b"password = hunter2\nround = %d\n" % i
                out.append(b"M 100644 inline config.ini\n" + _data(cfg))
            if i == 1:
                out.append(b"M 100644 inline secrets/k0.pem\n" + _data(b"key 0\n"))
        main_tip = mark
        made += 1
    return b"".join(out) + b"done\n"


def build(root: Path, n: int, env: dict[str, str]) -> tuple[Path, Path, Path]:
    pre = root / f"pre-{n}"
    subprocess.run(["git", "init", "-q", "-b", "main", str(pre)], env=env, check=True)
    subprocess.run(
        ["git", "-C", str(pre), "fast-import", "--quiet", "--done"],
        input=stream(n),
        env=env,
        check=True,
    )
    post = root / f"post-{n}"
    subprocess.run(
        ["git", "clone", "-q", "--mirror", "--no-local", str(pre), str(post)], env=env, check=True
    )
    rules = root / "rules.txt"
    rules.write_text("hunter2==>REDACTED\n", encoding="utf-8")
    subprocess.run(
        [
            _filter_repo(),
            "--force",
            "--quiet",
            "--invert-paths",
            "--path",
            "secrets/",
            "--replace-text",
            str(rules),
            "--message-callback",
            CALLBACK,
        ],
        cwd=post,
        env=env,
        check=True,
        capture_output=True,
    )
    return pre, post, post / "filter-repo" / "commit-map"


def measure() -> dict[str, object]:
    flt = parse_filter(tomllib.loads(FILTER))
    rows = []
    with tempfile.TemporaryDirectory(prefix="rv-bench-") as tmp:
        root = Path(tmp)
        (root / ".home").mkdir()
        env = git_env(root / ".home")
        for n in SIZES:
            pre, post, cmap_path = build(root, n, env)
            cmap = read_commit_map(cmap_path)
            times = []
            report = verify(pre, post, cmap, flt)  # warm-up (page cache, imports)
            for _ in range(3):
                t0 = time.perf_counter()
                report = verify(pre, post, cmap, flt)
                times.append(time.perf_counter() - t0)
                if not report.ok:
                    raise SystemExit(f"bench: honest rewrite did not PASS: {report.violations[0]}")
            wall = statistics.median(times)
            rows.append(
                {
                    "commits": report.commits,
                    "pruned": report.pruned,
                    "refs": report.refs,
                    "verify_seconds": round(wall, 2),
                    "ms_per_commit": round(1000 * wall / report.commits, 3),
                }
            )
            print(
                f"{report.commits:>5} commits ({report.pruned} pruned): PASS in {wall:.2f} s "
                f"({1000 * wall / report.commits:.3f} ms/commit)"
            )
            shutil.rmtree(pre)
            shutil.rmtree(post)
    git_version = subprocess.run(
        ["git", "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    return {
        "sizes": rows,
        "python": platform.python_version(),
        "git": git_version,
        "cpus": os.cpu_count(),
    }


def readme_line(result: dict[str, object]) -> str:
    rows = result["sizes"]
    assert isinstance(rows, list)
    last = rows[-1]
    return (
        f"{last['commits']:,} commits verified in {last['verify_seconds']} s "
        f"({last['ms_per_commit']} ms/commit)"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    result = measure()
    if not args.check:
        RESULT.parent.mkdir(exist_ok=True)
        RESULT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {RESULT.relative_to(HERE)}; README line: {readme_line(result)}")
        return 0
    recorded = json.loads(RESULT.read_text(encoding="utf-8"))
    ok = True
    for got, want in zip(result["sizes"], recorded["sizes"], strict=True):  # type: ignore[call-overload]
        same = {k: got[k] for k in ("commits", "pruned", "refs")} == {
            k: want[k] for k in ("commits", "pruned", "refs")
        }
        fast = got["verify_seconds"] <= 3 * want["verify_seconds"] + 0.5
        print(
            f"{got['commits']:>5}: counts {'same' if same else 'DIFFER'}, "
            f"{got['verify_seconds']} s now vs {want['verify_seconds']} s recorded"
            f"{'' if fast else ' (more than 3x slower)'}"
        )
        ok = ok and same and fast
    line = readme_line(recorded)
    if line not in README.read_text(encoding="utf-8"):
        print(f"README.md does not quote the recorded figure: {line!r}")
        ok = False
    print("bench --check:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
