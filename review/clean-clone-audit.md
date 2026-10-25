# Clean-clone audit with the network cut

A fresh `git clone` (sparse, this directory only) was made of the tree as published. Three new
virtual environments were created in it with `python -m venv`, on Python 3.12.3, 3.11.15 and
3.13.14, and `pip install -e ".[dev]"` ran in each. The README says that is the only step that
needs the network. Everything after it ran with the network cut, and then again with no guard
under a system-call tracer. The published tree itself, the single commit the repository is
released as, was then built from that clone and its suite run in a fourth environment.

## How the network was cut

Unprivileged network namespaces are blocked on the machine used (`unshare -rn` fails), so the cut
is two layers:

1. **Interpreter.** A `.pth` file in each environment's `site-packages` imports a module that
   installs an audit hook (`sys.addaudithook`). In every Python process started from that
   environment, filter-repo included, it refuses `socket.connect`, `socket.getaddrinfo`,
   `gethostbyname`, `gethostbyaddr`, `sendto`, `bind`, `urllib.Request` and
   `http.client.connect`. `HTTP_PROXY`/`HTTPS_PROXY` point at a closed port. It was checked live
   on all three interpreters before the run:
   ```
   PermissionError: network cut for the clean-clone audit: urllib.Request
   PermissionError: network cut for the clean-clone audit: socket.getaddrinfo
   ```
2. **Kernel.** A hook cannot see git, which runs as a separate process. So the quickstart, the
   suite and the benchmark ran a second time with **no** guard, under
   `strace -f -e trace=socket,connect,sendto,bind`. Result: **0 `socket()` calls of any address
   family**, and 0 `connect`, `sendto` or `bind`. A positive control under the same invocation
   (`python3 -c` opening a TCP socket to a closed port) did record `socket(AF_INET, …)`, so the
   tracer was working.

## What ran (network cut)

```
## quickstart (3.12)
make_fixtures exit=0
honest: exit=0  PASS: 7 commits checked (1 pruned as empty), 4 refs
extra-path-removed: exit=1  VIOLATION removed-undeclared
message-edited: exit=1  VIOLATION message-edited
date-changed: exit=1  VIOLATION author-date-changed
author-changed-no-map: exit=1  VIOLATION author-changed
parent-dropped: exit=1  VIOLATION parent-dropped
injected-commit: exit=1  VIOLATION injected-commit
tag-unmapped: exit=1  VIOLATION ref-unmapped
blob-replaced-no-rule: exit=1  VIOLATION blob-changed-undeclared
--- honest in full:
PASS: 7 commits checked (1 pruned as empty), 4 refs
exit=0
--- extra-path-removed in full:
VIOLATION removed-undeclared
  commit  374f73b2296236f2b03df4d63a217635d546cfef -> 5229a94de583fc90cee06ec1659caf0cc5c4f6a8  "Initial layout"
  path    docs/notes.md
  detail  pre has 100644 7edb01a5d8cf
FAIL: 1 violation(s); reached 1 commits checked (0 pruned as empty), 0 refs
exit=1
## lint/types/tests (Python 3.12)
Python 3.12.3
All checks passed!
28 files already formatted
Success: no issues found in 21 source files
115 passed in 13.27s
## lint/types/tests (Python 3.11)
Python 3.11.15
All checks passed!
28 files already formatted
Success: no issues found in 21 source files
115 passed in 15.27s
## lint/types/tests (Python 3.13)
Python 3.13.14
All checks passed!
28 files already formatted
Success: no issues found in 21 source files
115 passed in 17.48s
## bench --check (3.12)
 1250 commits (120 pruned): PASS in 2.05 s (1.637 ms/commit)
 2500 commits (240 pruned): PASS in 4.17 s (1.666 ms/commit)
 5000 commits (479 pruned): PASS in 8.64 s (1.728 ms/commit)
 1250: counts same, 2.05 s now vs 1.52 s recorded
 2500: counts same, 4.17 s now vs 3.2 s recorded
 5000: counts same, 8.64 s now vs 6.65 s recorded
bench --check: OK
```

`bench --check` passes when the counts match, each time is within three times the recorded
figure plus half a second, and the README still quotes the record. This run shared the machine
with other work (load average 11 on 12 cores). `ruff format` counts the Markdown files as well
as the 21 Python files. `git status --porcelain
--untracked-files=all` over the checkout, excluding the environments, was empty before and after
both runs. Nothing the audit ran writes into the tree.

## The published tree

The release is one commit built from the same clone: 32 files, every one of them in this
directory's tracked tree except the two maintainer notes, which are not published. Its own suite
ran in a fourth environment (Python 3.12.3):

```
All checks passed!
26 files already formatted
Success: no issues found in 21 source files
115 passed in 13.22s
```

## What it found

**The fixture generator made git read the machine's addresses.** An earlier run of this audit
was traced the same way. It recorded 275 UDP `socket()`+`connect()` pairs to
port 0 on the host's own addresses. That is glibc's local-address probe during a host-name
lookup, and it sends no packet: the trace showed 0 stream sockets, 0 non-netlink `sendto` and
0 connects to a non-zero port. The probe came from the fixture generator's porcelain calls
(`git checkout -b`, `git tag`). They write reflog entries, and with no identity set, git derives
one from the host name. The verifier alone opened 0 inet sockets. Fix: `git_env` pins a fallback
identity (`Fixture Builder <builder@example.invalid>`). Every fixture commit-map and ref id is
unchanged, checked against the previous generation. The final run above shows 0 sockets of any
kind.

**The public-text guard assumed the maintainer notes were on disk.** Its positive control
counted them in the checkout root, so on the published tree, which has none, the test failed
(`assert 0 >= 2`) while the other 114 passed. The control now derives the three note names from
constants held in the test, so it holds on both trees. Red on the published tree before the
change, green after; the suite is 115 on both.
