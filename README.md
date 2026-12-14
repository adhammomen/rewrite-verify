# rewrite-verify

Prove that a `git filter-repo` history rewrite changed only what it was declared to change,
commit by commit. It fails closed.

You rewrite history to remove a leaked secret, strip a trailer or fix an e-mail address. Then
you force-push and everyone else re-clones. Before that push, nobody usually checks that the
rewrite did *only* that: no file lost beyond the declared paths, no message edited beyond the
declared regex, no date shifted, no merge parent dropped, no commit slipped in, no tag left on
the old history. `rewrite-verify` checks all of it against a declaration you write down. It
exits non-zero with the first commit that differs and the exact difference.

Python ≥ 3.11 standard library plus the `git` binary. Offline. Nothing is written to either
repository.

## Quickstart (synthetic fixtures)

```sh
git clone https://github.com/adhammomen/rewrite-verify.git && cd rewrite-verify
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # the only step that needs the network
python tests/fixtures/make_fixtures.py /tmp/fx   # one base repo + 9 real filter-repo rewrites
cd /tmp/fx
```

`filter.toml` there is the declaration every fixture is checked against:

```toml
remove_paths = ["secrets/"]
replace_text = ["hunter2==>REDACTED"]
strip_message_lines = '^Co-Authored-By: .*$'

[options]
prune_empty = "auto"
```

The honest rewrite did exactly that:

```
$ rewrite-verify pre honest/post --commit-map honest/commit-map --filter filter.toml
PASS: 7 commits checked (1 pruned as empty), 4 refs
$ echo $?
0
```

This rewrite also deleted one file that was never declared:

```
$ rewrite-verify pre extra-path-removed/post --commit-map extra-path-removed/commit-map --filter filter.toml
VIOLATION removed-undeclared
  commit  374f73b2296236f2b03df4d63a217635d546cfef -> 5229a94de583fc90cee06ec1659caf0cc5c4f6a8  "Initial layout"
  path    docs/notes.md
  detail  pre has 100644 7edb01a5d8cf
FAIL: 1 violation(s); reached 1 commits checked (0 pruned as empty), 0 refs
$ echo $?
1
```

The other seven dishonest fixtures, same command (output trimmed to the kind and the detail):

| Fixture | First violation reported |
|---|---|
| `message-edited` | `message-edited` at "Fix typo in greeting": `line 1: expected b'Fix typo in greeting', post has b'Fix typos in greeting'` |
| `date-changed` | `author-date-changed` at "Expand notes": `1700014400 +0000 in pre, 1700014460 +0000 in post` |
| `author-changed-no-map` | `author-changed` at "Fix typo in greeting": `Bob Example` became `Robert Example` with no `[[identity]]` rule |
| `parent-dropped` | `parent-dropped` at "Merge feature": `expected parents ['af13d0d885ad', 'ec6883c3b15a'], post has ['af13d0d885ad']` |
| `injected-commit` | `injected-commit` "Innocuous cleanup" on `refs/heads/main`: `reachable in post, not the image of any pre commit` |
| `tag-unmapped` | `ref-unmapped` `refs/tags/v0.1`: `expected -> 120709c843a2, post -> 9d852074b133 (the pre-rewrite commit)` |
| `blob-replaced-no-rule` | `blob-changed-undeclared` README.md at "Initial layout": `line 3: expected b'maintainer: alice', post has b'maintainer: REDACTED'` |

On a real rewrite, filter-repo writes the commit-map to `POST/.git/filter-repo/commit-map`:

```sh
rewrite-verify old-clone new-clone --commit-map new-clone/.git/filter-repo/commit-map --filter filter.toml
```

## What it proves

For every commit reachable from `refs/heads/` and `refs/tags/` in PRE, with its image under the
commit-map in POST:

- **Tree.** Either the tree id is equal, or every difference is explained: a path removed by
  `remove_paths` / `remove_globs`, or a blob changed by `replace_text` into exactly the blob
  those rules produce. The expected blob is computed and hashed, not guessed. A declared path
  that is still present (`not-removed`) and a rule that should have fired but did not
  (`blob-replacement-mismatch`) fail as well. Added files, mode changes, type changes and
  submodule pointer changes fail.
- **Message.** Equal after removing the lines that fully match `strip_message_lines`.
  Whitespace-only differences are a violation by default. They are notes only if the filter
  sets `allow_message_whitespace`.
- **Identity and dates.** Author and committer name, e-mail, timestamp and timezone are
  preserved, or rewritten exactly as an `[[identity]]` rule says.
- **Parents.** The parent list is the commit-map image of PRE's parents, in order. Pruned
  parents follow filter-repo's own rules (a pruned commit is replaced by its new first parent;
  merges that become degenerate are trimmed), and `prune_empty` must match what was run, in both
  directions (`pruned-undeclared`, `not-pruned`, `pruned-nonempty`).
- **Other headers.** A dropped `gpgsig`, `mergetag` or tag signature is always reported. It
  fails unless `allow_signature_drop = true`. Encoding changes must be exactly the UTF-8
  re-encoding fast-export performs.
- **No injected commits.** Everything reachable in POST is the image of a PRE commit.
- **Nothing missing.** Every commit, tree and blob reachable in POST is present. Unchanged trees
  are compared by id, so without this check a POST with a deleted blob would pass.
- **Refs and tags.** Same set of branches and tags; each points at the image of its PRE target.
  Annotated tags stay annotated, with the same tagger, date and message (modulo the declared
  message and identity rules), and lightweight tags stay lightweight. A POST `refs/replace/`
  ref passes only in the shape filter-repo's `--replace-refs ...-and-add` writes (old commit →
  its image). Any other replace ref changes what git shows, so it fails. A detached POST
  `HEAD`, which is what a clone checks out, must name the image of a checked PRE commit (the
  shape filter-repo leaves, printed as a note); anything else is `ref-unmapped` on `HEAD`.
- **Canonicalised trees.** `fast-import` rewrites non-canonical trees (a `100664` mode, entries
  out of git's order). Identical content under a new tree id is a PASS with a
  `canonicalised-tree` note. A real mode change is not a canonicalisation.

The checks run in a fixed order, and "first" means first in that order: commit-map coverage,
then each PRE commit in topological order, then injected commits, then refs sorted by name,
then a detached POST `HEAD`.
`--all` lists every violation (same exit code). The full rule set, with the filter-repo source
each rule was read from, is in [DESIGN.md](DESIGN.md).

## What it cannot prove

- **That the declaration is the one you meant.** It checks the rewrite against the filter
  file. If that file forgot a secret, the verifier will faithfully pass a rewrite that kept it.
- **Anything outside `refs/heads/` and `refs/tags/`.** Stashes, notes, `refs/remotes/` and
  reflogs are listed as `out of scope` notes, not checked.
- **That removed content is gone from the object store.** It verifies history, not loose or
  packed objects. A POST that still holds the old blob unreachable passes. Use `git gc
  --prune=now` and `git count-objects -v` for that.
- **That the rewrite tool is filter-repo.** Any tool that writes the same `commit-map` format
  can be checked. The *semantics* of paths, `replace_text` and pruning are filter-repo 2.47.0's,
  read from its source. A tool with different semantics will fail honest runs, not pass
  dishonest ones.

## The declared filter

```toml
remove_paths = ["secrets/", "config/prod.env"]  # as `--invert-paths --path P`
remove_globs = ["*.pem"]                        # as `--invert-paths --path-glob G` (also G/*)
replace_text = ["hunter2==>REDACTED", "regex:AKIA[0-9A-Z]{16}==>AKIA-REMOVED"]  # --replace-text syntax
strip_message_lines = '^Co-Authored-By: .*$'    # lines fully matching are removed

[[identity]]                                    # as a --mailmap entry, exact "Name <email>"
from = "Old Name <old@example.invalid>"
to   = "New Name <new@example.invalid>"

[options]
prune_empty = "auto"               # "auto" | "never": what the rewrite was run with
allow_message_whitespace = false
allow_signature_drop = false
preserve_commit_encoding = false   # true iff the rewrite used --preserve-commit-encoding
```

Unknown keys, wrong types, invalid regexes and an empty filter are refused (exit 3). An empty
filter is refused because a declaration of "nothing" is far more often a truncated file than a
request.

## Exit codes

| Code | Name | Meaning |
|---:|---|---|
| 0 | `PASS` | Every check held. Notes may be printed; they never hide a difference. |
| 1 | `VIOLATION` | The rewrite did something undeclared, or skipped something declared. First violation printed. |
| 2 | `USAGE` | Bad command line. |
| 3 | `BAD_INPUT` | A repository, commit-map or filter could not be read or is malformed (shallow repository, grafts, mixed hash widths, duplicate commit-map entries…). |
| 4 | `UNCLASSIFIABLE` | Something the verifier has no rule for: an unknown commit header, an unknown file mode, replace refs in PRE, a re-encoded message from anything but a known character set. An internal error also exits 4, never 1. |

**Only 0 means verified.** Treat every other code as a stop.

Violation kinds: `commit-map-missing`, `image-missing`; `removed-undeclared`, `not-removed`,
`added`, `blob-changed-undeclared`, `blob-replacement-mismatch`, `mode-changed`,
`entry-type-changed`, `submodule-changed`; `message-edited`, `message-whitespace`;
`author-changed`, `committer-changed`, `author-date-changed`, `committer-date-changed`;
`parent-dropped`, `parent-added`, `parent-changed`, `parent-reordered`; `pruned-undeclared`,
`pruned-nonempty`, `not-pruned`; `encoding-changed`, `signature-dropped`, `signature-added`;
`injected-commit`; `object-missing`; `replace-ref`; `ref-missing`, `ref-extra`, `ref-unmapped`, `tag-edited`, `tag-signature`.

## The red/green suite

```sh
ruff check . && ruff format --check . && mypy && pytest
```

- `tests/test_redgreen.py`: the nine fixtures above through the CLI (exit code, kind, first bad
  commit or ref). For three of them, the converse: declare the change and the same POST passes.
- `tests/test_edges.py`: octopus and degenerate merges, both tag kinds (deleted, moved,
  retargeted, converted, message forged under the same tagger date), signed commits and tags,
  replace refs, originally-empty commits, `skip()`ped commits, canonicalised trees, Latin-1 and
  undecodable messages. Every edge case comes as a pair: an honest rewrite and a dishonest one.
- `tests/test_review_regressions.py`: one regression per finding of the security review in
  [review/security-review.md](review/security-review.md). Two of those findings were false PASSes
  (a forged commit-graph, a Python-only codec).
- All repositories are synthetic, built at test time by `tests/fixtures/` (fixed identities
  under `example.invalid`, fixed dates, no global git config). Every rewrite in them was produced
  by a real `git filter-repo` 2.47.0 run. A test proves two generations produce the same commit-maps and ref ids.

Each rule was also mutation-checked while it was built: the rule was switched off, a test had
to go red, and the change was reverted.

## Performance

Measured by `tools/bench.py` on a synthetic repository rewritten by a real filter-repo run (a
merge every 250 commits, a secrets-only commit every 10th); verifier time only, median of three:
5,000 commits verified in 6.65 s (1.33 ms/commit). 1,250 and 2,500 commits take 1.214 and
1.280 ms/commit ([bench/result.json](bench/result.json), Python 3.12, git 2.43).
`python tools/bench.py --check` re-measures and fails if this figure no longer matches the record.

One `git cat-file --batch` process per repository. Tree comparisons are memoised on (pre tree,
post tree, path), so a subtree shared by many commits is compared once.

## Limitations

- **Encodings.** filter-repo re-encodes through iconv. The verifier checks with Python's codec
  of the same name, and only for a fixed list of character sets both implement (Latin, CJK,
  Cyrillic, UTF-16/32...). Any other name is exit 4. Python codecs that are not character sets,
  such as `unicode_escape`, would otherwise let a forged POST pass. Where iconv and Python
  decode the same bytes differently, the result is a violation.
- **Replace refs in PRE are refused** (exit 4). fast-export follows them, so the rewritten
  history carries the replacement's content, which no filter rule describes.
- **Pruning** covers filter-repo's defaults and `--prune-empty never --prune-degenerate never`.
  Other combinations have no `prune_empty` value yet.
- **Callbacks.** A rewrite done with arbitrary `--*-callback` code is checkable only when its
  effect can be stated in this schema (paths, text replacement, message lines, identities).
  Anything else shows up as a violation.
- **Both repositories must be complete and local.** Shallow clones and grafts are refused.
  Git's commit-graph cache is ignored on every call, so a forged one cannot change ancestry.
- Run on Linux with git 2.43, Python 3.11, 3.12 and 3.13.

Prior-art check: [SURVEY.md](SURVEY.md). License: MIT.

Developed privately; first published as a single squashed commit; later fixes are separate commits.
