# Independent reproductions

This page records public, maintainer-checked reproductions of the exact MasuGate
`0.1.1` procurement fixture. It does not record informal demos, CI runs, author
runs, or the experimental event-history policy examples as independent
reproduction evidence.

## Current status

No qualifying independent reproduction report has been accepted yet.

| Required slot | Status | Independent operator | Clean environment | Reviewed commit | Public report | Maintainer check |
|---|---|---|---|---|---|---|
| 1 of 2 | Needed | — | — | — | — | — |
| 2 of 2 | Needed | — | — | — | — | — |

The table must remain incomplete until two different non-author, non-maintainer
operators have independently prepared and run the common fixture in two clean
environments. A blank, failed, or skipped report must not be presented as an
accepted reproduction. A failed or skipped run may still be linked below as a
useful non-qualifying report when its status is explicit.

## Qualification rules

The authoritative requirements are in
[Review MasuGate](../../REVIEWING.md#independent-reproduction-reports). A
maintainer checks operator independence, environment cleanliness, exact command
use, version and commit binding, result vocabulary, cleanup, and safe public
reporting before changing a slot to `Accepted`.

Two reports are independent only when they have different operators and
independently prepared machines or VMs. CI, an author-operated run, or two
machines prepared and operated by the same author cannot fill the table.

## Report template

Copy this template into a Review and reproduction Discussion once that
repository surface is enabled, or use a focused issue until then. A proposed
report document is also acceptable. Do not commit generated evidence archives.

```text
Report ID and public Discussion URL:
Operator name and GitHub handle:
Relationship to MasuGate:
Independence attestation:

Checkout commit (full SHA):
Release identity: masugate-openclaw-reference/0.1.1
OS and architecture:
Python / Git / Node / npm / uv / Docker / Compose versions:
Environment origin (local, institutional, or cloud):
Fresh machine or VM and fresh clone:
Existing shared base-image caches, if any:
Source checkout `git status --short` before setup (or CLEAN):

Documented commands followed verbatim: yes/no
Every command deviation:
One-time setup result and elapsed time: PASS/FAIL/SKIPPED
Procurement demonstration result and elapsed time: PASS/FAIL/SKIPPED
Verifier result: PASS/FAIL/SKIPPED
Cleanup result: PASS/FAIL/SKIPPED
Retained candidate `git status --short` after demonstration and verifier,
before setup cleanup (or CLEAN):
setup-manifest.json SHA-256 or MISSING:
procurement.json SHA-256 or MISSING:
run-metadata.json SHA-256 or MISSING:
Source checkout `git status --short` after all cleanup (or CLEAN):
Concise nonsecret output or failure reason:

Claim or boundary reviewed:
What the result establishes:
What the result does not establish:
Confirmation that no credentials, private data, private paths, generated
archives, customer identifiers, or sensitive logs were published:
```

## Maintainer acceptance note template

```text
Checked by:
Check date:
Operator independence checked: yes/no
Clean-environment requirement checked: yes/no
Exact common-fixture path checked: yes/no
Commit and 0.1.1 identity checked: yes/no
Statuses, deviations, timing, and cleanup checked: yes/no
Clean-tree status before and after checked: yes/no
Three SHA-256 digests or explicit MISSING statuses checked: yes/no
Safe public-report requirement checked: yes/no
Disposition: Accepted / Non-qualifying PASS / FAIL / SKIPPED / Needs information
Reason:
```

Acceptance records only the bounded result of the named run. It does not extend
MasuGate's release claims, establish production readiness, or cover the
experimental event-history provider.

Version: `0.1.1` (research preview). Next: [Artifact evaluation](../artifact-evaluation.md).
