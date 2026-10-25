"""``rewrite-verify PRE POST --commit-map MAP --filter FILTER.toml``."""

from __future__ import annotations

import argparse
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path

from rewrite_verify.commitmap import read_commit_map
from rewrite_verify.engine import Report, Violation, verify
from rewrite_verify.exitcodes import BadInput, Exit, Unclassifiable
from rewrite_verify.filterspec import read_filter
from rewrite_verify.gitrepo import Repo


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        print(f"rewrite-verify: error: {message}", file=sys.stderr)
        raise SystemExit(Exit.USAGE)


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="rewrite-verify",
        description="Prove a git filter-repo rewrite changed only what the filter declares.",
        epilog="Exit codes: 0 PASS, 1 VIOLATION, 2 USAGE, 3 BAD_INPUT, 4 UNCLASSIFIABLE.",
    )
    p.add_argument("pre", type=Path, help="repository before the rewrite")
    p.add_argument("post", type=Path, help="repository after the rewrite")
    p.add_argument("--commit-map", required=True, type=Path, help="filter-repo's commit-map")
    p.add_argument("--filter", required=True, type=Path, help="declared filter (TOML)")
    p.add_argument(
        "--all",
        action="store_true",
        help="list every violation instead of stopping at the first (same exit code)",
    )
    return p


def format_violation(v: Violation) -> list[str]:
    lines = [f"VIOLATION {v.kind}"]
    if v.pre_commit or v.post_commit:
        subject = f'  "{v.subject}"' if v.subject else ""
        lines.append(f"  commit  {v.pre_commit or '-'} -> {v.post_commit or '-'}{subject}")
    if v.ref:
        lines.append(f"  ref     {v.ref}")
    if v.path:
        lines.append(f"  path    {v.path}")
    lines.append(f"  detail  {v.detail}")
    return lines


def format_report(report: Report) -> list[str]:
    lines = [f"note: {n}" for n in report.notes]
    for v in report.violations:
        lines += format_violation(v)
    summary = (
        f"{report.commits} commits checked ({report.pruned} pruned as empty), {report.refs} refs"
    )
    if report.ok:
        lines.append(f"PASS: {summary}")
    else:
        lines.append(f"FAIL: {len(report.violations)} violation(s); reached {summary}")
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with Repo(args.pre, "pre") as pre:
            pre.refuse_replace_refs()  # names the cause before any commit-map symptom
        cmap = read_commit_map(args.commit_map)
        flt = read_filter(args.filter)
        report = verify(args.pre, args.post, cmap, flt, stop_at_first=not args.all)
    except BadInput as exc:
        print(f"BAD_INPUT: {exc}", file=sys.stderr)
        return Exit.BAD_INPUT
    except Unclassifiable as exc:
        print(f"UNCLASSIFIABLE: {exc}", file=sys.stderr)
        return Exit.UNCLASSIFIABLE
    except Exception:
        # A bug must not surface as Python's exit 1, which reads as VIOLATION; nor as a pass.
        traceback.print_exc()
        print("UNCLASSIFIABLE: internal error (traceback above)", file=sys.stderr)
        return Exit.UNCLASSIFIABLE
    print("\n".join(format_report(report)))
    return Exit.PASS if report.ok else Exit.VIOLATION


if __name__ == "__main__":
    sys.exit(main())
