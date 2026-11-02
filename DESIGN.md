# DESIGN — rewrite-verify

`rewrite-verify PRE POST --commit-map MAP --filter FILTER.toml`

Given the repository before a history rewrite (PRE), the repository after it (POST), the
`commit-map` that `git filter-repo` wrote, and a **declared filter**, decide whether the rewrite
did exactly what was declared and nothing else. The answer is PASS, or the first violating commit
and the exact difference. Anything the verifier cannot classify is a failure, never a pass.

## 1. Inputs

### 1.1 `commit-map` (format observed from a real run)

Recorded from `git filter-repo` 2.47.0 run on a synthetic repository (`tests/fixtures/`):

```
old                                      new
0eab17dd460fc64f85ec5975b83b9924f7dcaa49 e14dc79d5a5905e43d7d49a284d76025c4d1ebeb
345412fa0f8b564729872df78e82a33f63ad3c23 0000000000000000000000000000000000000000
```

- First line is the header `old` / `new`, padded with spaces to hash width. Required.
- Each further line: two lowercase hex object names separated by a single space.
- A `new` of all zeros means the commit was **pruned** (it became empty, or a degenerate merge).
- filter-repo writes it to `POST/.git/filter-repo/commit-map`; `ref-map` sits beside it and is
  not an input (refs are checked from the repositories themselves).

Parsing is strict. The following are input errors (exit 3), not things to skip: a missing or
different header, a line that is not exactly two hashes, hashes of mixed width (SHA-1 and
SHA-256), an `old` listed twice, two non-zero `old`s mapping to the same `new`.

### 1.2 The declared filter (`FILTER.toml`)

```toml
# Paths removed from every commit, matched as filter-repo matches `--path P`: P equals the path,
# or P is a leading directory of it (with or without a trailing "/"). "secrets" therefore removes
# the file "secrets" and everything under "secrets/", but not "secrets.txt".
# Mirrors `--invert-paths --path P`.
remove_paths = ["secrets/", "config/prod.env"]
# fnmatch globs matched against the full path ("*" crosses "/"). Mirrors
# `--invert-paths --path-glob G`, including filter-repo's extra pattern: a G that does not end in
# "*" also matches G + "/*" (G + "*" if G ends in "/"), so a glob naming a directory removes
# everything under it.
remove_globs = ["*.pem"]

# Blob replacement rules, in the same syntax as a filter-repo --replace-text file. The verifier
# applies them the way filter-repo does: all literal rules in order, then all regex/glob rules in
# order; the default replacement is "***REMOVED***"; blobs with a NUL byte in their first 8192
# bytes are binary and left untouched.
replace_text = ["hunter2==>REDACTED", "regex:AKIA[0-9A-Z]{16}==>AKIA-REMOVED"]

# Lines of the commit message that fully match this regex are removed (see §3.3).
strip_message_lines = '^Co-Authored-By: .*$'

# Identity rewrites applied to author and committer. Exact "Name <email>" match.
[[identity]]
from = "Old Name <old@example.invalid>"
to   = "New Name <new@example.invalid>"

[options]
prune_empty = "auto"            # "auto" | "never" — must match what the rewrite was run with
allow_message_whitespace = false
allow_signature_drop = false
preserve_commit_encoding = false  # true iff the rewrite ran with --preserve-commit-encoding
```

Unknown keys, wrong types, an invalid regex, or an empty filter (nothing declared) are input
errors (exit 3). An empty filter is refused because "verify that nothing changed" is a
different, trivially stated question (`git rev-parse` on both sides) and a filter that declares
nothing is far more often a mistake than a request.

## 2. Exit codes

| Code | Name | Meaning |
|---:|---|---|
| 0 | `PASS` | Every check held. Notes (e.g. canonicalised trees) may be printed; they never hide a difference. |
| 1 | `VIOLATION` | The rewrite did something the filter does not declare, or failed to do something it does. The first violation is printed with the pre-image commit, the post-image commit and the exact difference. |
| 2 | `USAGE` | Bad command line. |
| 3 | `BAD_INPUT` | A repository, commit-map or filter could not be read or is malformed. |
| 4 | `UNCLASSIFIABLE` | The verifier met something it has no rule for (an unknown commit header, an object of an unexpected type, a submodule entry where a blob was expected in a replacement rule…). This is the fail-closed path: a checker that passes whatever it does not understand passes wrongly. An unexpected internal error also exits 4 (with its traceback): Python's own exit status for an uncaught exception is 1, which would read as VIOLATION. |

Only 0 means "verified". Every other code must make a pipeline stop.

## 3. Invariants — what is checked

The pre commits are visited in `git rev-list --topo-order --reverse` order over all pre refs in
the checked namespaces (`refs/heads/`, `refs/tags/`), so parents are always checked before
children and "first violating commit" is well defined and repeatable.

### 3.1 Commit-map coverage
- Every commit reachable from a checked pre ref has exactly one entry. A missing entry is a
  violation.
- Every non-zero `new` exists in POST as a commit. A missing object is a violation.
- A zero `new` is allowed only when `prune_empty = "auto"` (otherwise `pruned-undeclared`)
  **and** filter-repo's own `_prunable` rule holds (read from its 2.47.0 source):
  - a non-merge commit that changed files in pre is prunable only if it became empty: its
    expected tree (§3.2) equals the actual post tree of its new first parent (or is empty, for
    a root);
  - a commit that was already empty in pre is prunable only if a parent of it was pruned;
  - a merge is prunable only if it became degenerate (§3.5) and its expected tree equals the
    post tree of the one remaining parent.
  Anything else pruned is `pruned-nonempty`, with the first path it still changes. A pruned
  commit's image (used for its children and refs) is that new first parent, or none.
- The converse holds too: with `prune_empty = "auto"`, a commit that the rule above prunes but
  POST kept is `not-pruned`. The declaration has to match the run in both directions.
- A commit a `--commit-callback` dropped with `commit.skip()` has **no** entry at all (observed:
  filter-repo omits it), so it is `commit-map-missing`, not a prune.
- Violations: `commit-map-missing` (a reachable pre commit has no entry), `image-missing` (the
  mapped commit is not in POST).

### 3.2 Tree
The expected post tree is the pre tree with the declared paths removed and the declared
replacements applied to every non-binary blob. It is compared with the actual post tree as a
flat map `path → (mode, blob id)`. Equal → pass. Otherwise the first differing path (in byte
order) is reported and classified:

| Classification | Example |
|---|---|
| `removed-undeclared` | `docs/notes.md` exists in the expected tree, missing in post |
| `not-removed` | a declared path is still present in post |
| `added` | a path in post that the expected tree does not have, including an empty directory (fast-import never writes an empty tree) |
| `blob-changed-undeclared` | same path, different content, and no rule changes the pre blob |
| `blob-replacement-mismatch` | a rule applies but post content ≠ the rule applied to pre content |
| `mode-changed` | same content, different mode (not a canonicalisation, see §4) |
| `entry-type-changed` | a directory in one tree is a file, link or submodule in the other |
| `submodule-changed` | a submodule (gitlink) entry points at a different commit |

Submodule entries (mode 160000) are compared by commit id and never have rules applied.

### 3.3 Message
The expected message is the pre message with every line that fully matches
`strip_message_lines` removed; if at least one line was removed, trailing blank lines are then
removed and the message ends in exactly one `\n`. Byte-equal → pass. If the two differ **only in
whitespace** the difference is still a violation (`message-whitespace`) unless
`allow_message_whitespace = true`, in which case it is printed as a note — reported, never
hidden. Any other difference is `message-edited`, with the first differing line shown.

### 3.4 Identity and dates
Author and committer lines are compared field by field: name, email, timestamp, timezone.
Name/email may differ only by an exact `[[identity]]` mapping; timestamp and timezone must be
byte-equal. Violations: `author-changed`, `committer-changed`, `author-date-changed`,
`committer-date-changed`.

### 3.5 Parents
For each pre parent, compute its image: the mapped `new`, or, if pruned, the pruned commit's
image (§3.1). The expected post parent list reproduces filter-repo's
`_maybe_trim_extra_parents` with its default `--prune-degenerate auto`:

1. parents whose image is none (whole history pruned) are removed;
2. with `prune_empty = "auto"` and two or more parents left, a parent is dropped as redundant
   only if **its own pre parent was pruned** and it is then a duplicate of an earlier image, or
   an ancestor (in POST) of another image while its pre parent was not an ancestor (in PRE) of
   that other pre parent — an intentional `--no-ff` merge of an ancestor is kept;
3. if that would leave fewer than two parents the merge is *degenerate*: it keeps the list from
   step 1 unless it is pruned (§3.1).

`prune_empty = "never"` means `--prune-empty never --prune-degenerate never`: only step 1
applies. A kept degenerate merge whose step-1 list contains a duplicate is `UNCLASSIFIABLE`.
Post parents must equal the expected list exactly. Violations: `parent-dropped`,
`parent-added`, `parent-reordered`, `parent-changed`.

### 3.6 Other commit headers
`tree`, `parent`, `author`, `committer` are covered above; `encoding` has its own rule
(§3.6a). `gpgsig` / `gpgsig-sha256` present in pre and absent in post is a `signature-dropped`
violation unless `allow_signature_drop = true`, and is **always** reported, pass or fail. A
signature present in post at all is a violation (a signature cannot survive a content change,
so one in post was added: `signature-added`). `mergetag` follows the same rule as `gpgsig`.
Observed: filter-repo drops all three, and the signature on an annotated tag. Any header the
verifier does not know is `UNCLASSIFIABLE` (exit 4).

### 3.6a Encoding

filter-repo runs `git fast-export --reencode=yes` unless given `--preserve-commit-encoding`.
Observed on filter-repo 2.47.0 / git 2.43 with synthetic commits: a message whose `encoding`
header iconv can convert is re-encoded to UTF-8 and the header dropped (`ISO-8859-1`, `utf8`, a
valid `UTF-8`); one it cannot convert keeps its header and bytes (`X-BOGUS`, invalid `UTF-8`,
invalid `SHIFT_JIS`); a message with no header passes through byte for byte, UTF-8 or not.
The verifier:

- header equal in PRE and POST → the message is compared byte for byte (§3.3);
- PRE has a header, POST has none, `preserve_commit_encoding = false` → the PRE message is
  decoded with Python's codec of that name and re-encoded as UTF-8, then compared (§3.3); a
  `re-encoded` note is printed. Only a fixed list of character sets that iconv also implements
  is accepted (`engine.TRANSCODABLE`, by Python's canonical codec name). Any other name,
  including a Python codec that is not a character set (`unicode_escape`, `punycode`,
  `undefined`), is `UNCLASSIFIABLE`. If the bytes are not valid in that encoding, fast-export
  would have kept the header, so it is `encoding-changed`;
- any other header difference (added, changed, or dropped under `preserve_commit_encoding =
  true`) is `encoding-changed`.

Python's codecs and iconv can disagree on a few legacy encodings. For a listed character set,
a disagreement means POST (iconv's output) differs from the verifier's decoding, which is a
violation. The list exists because the security review showed that without it, the rule was not
fail-closed: with `encoding unicode_escape`, a forged POST could drop the header and replace the
message with text that Python "decodes" from the escaped bytes, and that passed.

### 3.7 Refs and tags
For every pre ref in the checked namespaces, POST must have the same ref name pointing at the
image of the pre target (§3.5 rule for pruned targets). A pre ref whose whole history was pruned
must be absent in POST. For an annotated tag, the post tag object must have the same name
and type, the same tagger (under the identity map, dates byte-equal: `tagger-changed`,
`tagger-date-changed`), the same message after `strip_message_lines` (filter-repo's message
callbacks see tag messages too), and point at the image of the pre target. A tag of a tag, tree
or blob has no rule yet and is `UNCLASSIFIABLE`. A tag signature is always
stripped by filter-repo (`fast-export --signed-tags=strip`), so it is handled like a commit
signature. Violations: `ref-missing`, `ref-extra`, `ref-unmapped` (points at something that is
not the expected image — including a pre-image hash left behind), `tag-edited`.

### 3.7a A detached HEAD in POST
`for-each-ref` does not list `HEAD`, so §3.7 never sees it. A symbolic `HEAD` names an ordinary
ref, checked or out of scope like any other. A detached `HEAD` names a commit directly, and that
commit is what a clone of POST checks out. Observed: filter-repo moves a detached `HEAD` to the
image of the commit it was on. So a detached POST `HEAD` passes, with a note, when it names the
image of a checked pre commit (everything reachable from an image is already checked, and
§3.9's missing-object check is run on it too); anything else is `ref-unmapped` on `HEAD`,
marked "(the pre-rewrite commit)" when it is one. Which image it names is not checked: the
commit `HEAD` sat on before the rewrite is not recorded anywhere the verifier can read, and
every image is content the verifier has already checked.

### 3.8 No injected commits
Every commit reachable from a POST ref in the checked namespaces must be a non-zero `new` in the
commit-map. Anything else is `injected-commit`, reported with the first ref (by name) it is
reachable from — with one exception: a **pre-image** (an `old` in the commit-map that is not also
some `new`) is skipped here, because the only ways to reach one are a ref pointing straight at
it, a post commit listing it as a parent, or an injected commit — reported by §3.7, §3.5 and
this check respectively, each with a more exact diagnosis ("tag left on the pre-rewrite commit"
rather than "unknown commit").

### 3.9 Nothing missing
Every object reachable from a POST ref in the checked namespaces must be present
(`rev-list --objects --missing=print`); otherwise `object-missing`. The tree comparison stops at
equal ids and never reads an unchanged blob, so without this a POST with that blob deleted would
pass.

### 3.10 Replace refs in POST
filter-repo's `--replace-refs ...-and-add` writes `refs/replace/<old commit>` pointing at the old
commit's image. That shape passes with a note. Any other POST replace ref makes git show objects
other than the history (the security review used one to bring a removed secret back into `git
show`), so it is `replace-ref`.

### Order of checks and "first"
1. commit-map parse and coverage (§3.1)
2. each pre commit in topological order: tree, message, identity/dates, parents, headers
3. injected commits, in `rev-list --topo-order --reverse` order of POST; then missing objects
   (§3.9)
4. refs and tags, sorted by ref name; then a detached POST `HEAD` (§3.7a); then POST replace
   refs, sorted by name (§3.10)

Injection comes before refs because a branch moved onto an injected commit is better reported
as the injected commit than as a ref pointing somewhere unexpected.

The first violation found in that order is the one reported and sets the exit code; `--all`
lists every violation (the exit code is the same).

## 4. The canonicalisation rule

filter-repo re-writes every tree through `git fast-import`, which always writes canonical trees.
A pre tree that is non-canonical (for instance a `100664` file mode, which old Git versions
produced, or entries in non-canonical order written by third-party tools) therefore gets a
**different tree id with identical content**. The filter-repo FAQ notes this. The rule:

> If the tree ids differ but the flat maps are equal after mapping each pre mode to its
> canonical form (`100664`/`100755`-like group-writable modes → `100644`/`100755`; any mode
> `fast-import` normalises), the result is **PASS with a `canonicalised-tree` note**: for a mode,
> the path and both modes; for entries out of git's order (names compared with a trailing `/`
> on directories), the pre tree, its directory and the post tree.

Both were observed on a real run: a pre tree with a `100664` entry listed before a name that
sorts earlier came out of filter-repo as a sorted tree with `100644`.

Only mode normalisation that `fast-import` itself performs is accepted. A mode change that is
not a canonicalisation (`100644` → `100755`) is `mode-changed`.

## 4a. Reading repositories

Every git call runs with `core.useReplaceRefs=false` and `GIT_NO_REPLACE_OBJECTS=1`: a replace
ref would make the verifier read an object other than the one history names. Every call also
runs with `core.commitGraph=false`. The commit-graph file is a cache of parents that git trusts
without checking, and the parent-trimming rule (§3.5) and the injection check (§3.8) ask git
about POST's ancestry. The security review forged a commit-graph and hid a dropped octopus parent
that way. `info/grafts` is looked for in both the git dir and the common dir, because a linked
worktree reads grafts from the common dir.

A PRE with any `refs/replace/` ref is `UNCLASSIFIABLE`, checked before the commit-map is read.
filter-repo's fast-export **follows** replace refs (observed: the rewritten branch carried the
replacement commit's tree, and the real commit and its replacement both mapped to one new
commit). The rewrite therefore bakes the replacement's content into history. That is an
undeclared content change the verifier has no rule for, and the commit-map collision it causes
would otherwise be reported as a symptom (BAD_INPUT) instead of the cause. A shallow
repository or one with `info/grafts` is `BAD_INPUT` — its parent links are not its history.
Different hash widths across PRE, POST and the commit-map are `BAD_INPUT`.

## 5. What it cannot prove

- That the **declared** filter is the **intended** one. It proves the rewrite matches the
  declaration; a declaration that forgets a secret is verified faithfully.
- Anything about objects not reachable from the checked namespaces (stashes, reflogs, notes,
  `refs/remotes/`). They are listed as out-of-scope in the report, not checked.
  (`refs/replace/` in PRE is refused, §4a; in POST it is checked, §3.10.)
- That the POST repository contains no unreachable copy of removed content (use
  `git count-objects` / `git gc` for that — the verifier checks history, not the object store).

## 6. Performance

One `git cat-file --batch` process per repository; trees are compared through a memo keyed by
`(pre tree id, post tree id, path prefix)`, so a subtree shared by many commits is checked once.
Work is linear in the number of commits plus the number of distinct (sub)trees. The measured wall
time on a 5,000-commit synthetic repository is reported in the README and re-measured by
`tools/bench.py --check`. That run fails if the verifier no longer PASSes, if the counts
change, if it is more than 3× slower than the record, or if the README does not quote the
recorded figure.
