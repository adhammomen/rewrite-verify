# SURVEY — does this already exist?

Searched 2026-09-25, before any code was written. The question: is there a tool that takes the
before and after repositories of a history rewrite and proves, commit by commit, that only the
declared changes happened?

| Candidate | What it does | Verifies per commit? |
|---|---|---|
| `git filter-repo` 2.47.0 (newren/git-filter-repo) | Performs the rewrite. Writes `.git/filter-repo/commit-map` and `ref-map`. `--analyze` reports paths, renames and sizes, and its docs suggest re-running `--analyze` after filtering "to verify the changes look correct". | No. `--analyze` is an aggregate size/path report; nothing compares trees, messages, identities, dates or topology between old and new. |
| filter-repo `contrib/filter-repo-demos` (barebones-example, insert-beginning, signed-off-by, lint-history, clean-ignore, filter-lamely, bfg-ish, convert-svnexternals) | Examples of rewrites built on the filter-repo library. | No. All of them rewrite; none verifies. |
| BFG Repo-Cleaner | Performs rewrites; by default "doesn't modify the contents of your latest commit" on the HEAD branch (protected commits). | No. Its documentation describes no comparison of old against new history; the suggested follow-up is to examine the repository and run `git gc`. |
| `git range-diff` (git 2.43 man page) | Pairs commits of two ranges by least-cost assignment over a "diff of diffs" of author, message and patch, then shows the differences. | No. The pairing is by similarity, not by an authoritative map; committer and dates are not part of what it compares; it has no notion of a declared filter; and it displays differences for a human rather than failing. A dishonest edit beyond the declaration is one more hunk to eyeball. |
| CGdiego/GitHub-History-Rewriter (1 star, MIT) | PowerShell scripts that rewrite author e-mails; its "verify" step re-clones and searches every ref for the old e-mail. | No. Its verification is identity-only ("searches every accessible reference for the old email"); trees, content, dates, messages and parents are not compared. |
| Ad hoc advice (`git ls-files \| wc -l`, `git log -S`) in tutorials | Spot checks after filtering. | No. Counts and searches, not an equivalence check. |

**Result: nothing does this.** The closest artifacts are filter-repo's own `commit-map` (the
input this tool reads) and `range-diff` (similarity pairing, no filter semantics, no verdict). The one
behaviour to handle that the filter-repo documentation itself mentions is tree
canonicalisation: `fast-import` rewrites non-canonical trees, so a tree id can change with its
content unchanged. `DESIGN.md` §4 makes that case a PASS with a note.

Searches run: "verify git filter-repo rewrite commit-map tree equivalence tool";
"\"filter-repo\" verify rewritten history only removed declared paths audit";
"github tool compare two git repositories after history rewrite verify commits trees authors
dates unchanged"; plus a direct read of the filter-repo `contrib/filter-repo-demos` directory
and the GitHub-History-Rewriter README.

Sources:
- https://github.com/newren/git-filter-repo
- https://github.com/newren/git-filter-repo/tree/main/contrib/filter-repo-demos
- https://www.mankier.com/1/git-filter-repo
- https://rtyley.github.io/bfg-repo-cleaner/
- https://github.com/CGdiego/GitHub-History-Rewriter
