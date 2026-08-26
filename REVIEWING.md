# Review MasuGate

MasuGate welcomes bounded reviews from researchers, maintainers, developers,
and artifact evaluators. Choose the path that fits the time and environment you
have. Share the result in the repository's Discussions surface once it is
enabled; until then, use a focused
[issue](https://github.com/masugate/masugate/issues). A failure, a documented
skip, or one clearly stated concern can be more useful than an unqualified
pass.

The time ranges below are review targets, not execution guarantees. The cold
artifact setup alone may take up to 15 minutes. The supported reproducibility
target is Linux/amd64 with CPython 3.12 and the prerequisites named in
[Artifact evaluation](docs/artifact-evaluation.md). Never use production data,
accounts, credentials, or state for a review.

## 15 minutes: challenge one boundary

This path needs no local setup.

1. Read the [three concrete contributions](README.md#three-concrete-contributions)
   and the [research-preview boundary](README.md#flagship-result).
2. Choose one affirmative claim or excluded guarantee from
   [Claims and limitations](docs/claims-and-limitations.md).
3. Follow its named premise and evidence path. Check whether the public wording,
   implementation reference, and stated limitation agree.
4. Report one of: `CLEAR`, `QUESTION`, or `DEFECT`, with the page or source path
   you inspected and a concise reason.

This is a documentation or claim-boundary review. It is not runtime
reproduction evidence.

## 30 minutes: reproduce the common fixture

This path runs the credential-free `0.1.1` procurement fixture from a clean
checkout on the supported Linux/amd64 profile.

1. Start from a fresh clone at the exact commit you intend to report. Confirm
   `git status --short` is empty and record `git rev-parse HEAD`.
2. Check the [platform and resource profile](docs/artifact-evaluation.md#platform-and-resource-profile).
   The cold setup needs Docker Compose, CPython 3.12, anonymous access to the
   lock- or digest-bound public inputs, and up to 8 GiB of free disk.
3. Run the exact [one-time reviewer setup](docs/artifact-evaluation.md#exact-one-time-setup).
4. Disconnect or block network access, provide no credentials, and run the
   exact [five-minute procurement demonstration](README.md#five-minute-local-demonstration),
   including `scripts/verify-flagship-demo.py`.
5. Follow the documented cleanup. Do not use `--keep-stack` for this path.

Record `git status --short` in the reviewed source checkout before setup. After
the demonstration and verifier, but before deleting the reviewer setup, record
the same status in `$MASUGATE_CANDIDATE_DIR`. Compute SHA-256 digests for
`/tmp/masugate-reviewer-setup/setup-manifest.json`,
`/tmp/masugate-five-minute-demo/evidence/procurement.json`, and
`/tmp/masugate-five-minute-demo/evidence/run-metadata.json` before removing the
documented disposable outputs. If a file is absent, report `MISSING` rather
than inventing a digest. After all documented cleanup, record the source
checkout status again.

Report the setup and demonstration separately. A missing prerequisite or a
`SKIPPED` live gate is not a pass. Use the result vocabulary and failure
interpretation in [Expected results](docs/expected-results.md) and
[Reproduction](docs/reproduction.md).

This is the only path here that can count toward the two requested independent
reproductions of the common fixture. A qualifying run must satisfy every
requirement under [Independent reproduction reports](#independent-reproduction-reports).

## 60 minutes: trace and challenge an evidence path

Complete the 30-minute path, then choose one claim in the
[claim-to-gate map](docs/testing.md#claim-to-gate-map). Trace the claim from its
wording through the named implementation and expected result. From the retained
reviewer environment, the following deterministic checks provide a bounded
starting point:

```sh
. /tmp/masugate-reviewer-setup/reviewer.env
cd "$MASUGATE_CANDIDATE_DIR"
"$MASUGATE_REVIEWER_PYTHON" scripts/build-reference-release.py --verify-only
"$MASUGATE_REVIEWER_PYTHON" -m pytest \
  tests/test_pss.py tests/test_flagship_demo_verifier.py
```

State which claim you reviewed, why the selected check is relevant, and what it
does not establish. Report any command deviation.

The branch also contains an **experimental**, opt-in event-history provider.
It is outside the `0.1.1` release claims and is not a substitute for the common
fixture. After the core path, its five deterministic policy examples can be
reviewed separately with:

```sh
"$MASUGATE_REVIEWER_PYTHON" -m pytest -q -vv \
  tests/test_event_history_provider.py -k policy_example
```

Label that result `EXPERIMENTAL EVENT HISTORY`. Read
[Bounded event history for policy](docs/event-history-provider.md) and its
[threat model](docs/event-history-threat-model.md) before drawing conclusions.
The examples do not validate PostgreSQL durability, trigger enforcement, or
concurrency when the real PostgreSQL tier was not run.

## Independent reproduction reports

A report counts toward the requested two clean, non-author reproductions only
when all of the following are true:

- The operator is not a MasuGate paper author or repository maintainer and did
  not prepare the fixture, source checkout, cache, release directory, or machine
  used for the run.
- The run begins on a freshly provisioned machine or VM with a fresh clone and
  no retained MasuGate setup, candidate, demo output, or project-specific Docker
  resources. Record whether shared base-image caches existed.
- It runs the exact 30-minute common-fixture path without credentials or a
  production resource. Every deviation is recorded.
- The report identifies the operator, relationship to the project, checkout
  commit, `masugate-openclaw-reference/0.1.1` release identity, OS and
  architecture, Python/Git/Node/npm/uv/Docker/Compose versions, and whether the
  environment was local, institutional, or cloud hosted.
- The report records setup status and elapsed time, demonstration status and
  elapsed time, verifier status, cleanup status, and `PASS`, `FAIL`, or
  `SKIPPED` without relabeling a failure or skip.
- The report records the exact `git status --short` output from the reviewed
  source checkout before setup, from the retained clean candidate after the
  demonstration and verifier but before setup cleanup, and from the source
  checkout after all cleanup. Empty output is recorded explicitly as `CLEAN`.
- The report records a SHA-256 digest or explicit `MISSING` status for
  `setup-manifest.json`, `procurement.json`, and `run-metadata.json` at the
  paths named in the 30-minute path.
- The report includes the exact commands or a statement that the documented
  commands were followed verbatim, plus all nonsecret deviations and concise
  nonsecret output needed to understand the result.
- The operator confirms that no credentials, private paths, customer data,
  generated archives, or sensitive logs were published.

Use the report template and status table in
[Independent reproductions](docs/reproductions/README.md). Two different runs
must have different independent operators and independently prepared clean
environments. CI, a rerun by an author, or two VMs prepared and operated by the
same author does not satisfy this requirement. The table remains incomplete
until maintainers have checked two qualifying reports; repository text must not
imply that independent reproduction has happened before then.

## Maintainer response

Yuxiang Peng ([@PicksPeng](https://github.com/PicksPeng)) is the primary response
owner. Xiaodi Wu ([@xiaodiwu-umd](https://github.com/xiaodiwu-umd)) is the
backup; private routing uses
[masugate.governance@gmail.com](mailto:masugate.governance@gmail.com).

In-scope public review reports, contribution questions, issues, and pull
requests receive an initial acknowledgement or a request for missing
information within two business days. Business days are measured in
`America/New_York`, Monday through Friday, excluding U.S. federal holidays.
This is an acknowledgement target, not a resolution, fix, acceptance, review,
or merge deadline. See [Support](SUPPORT.md) for routing and exclusions.

Version: `0.1.1` (research preview). Next: [Contributing](CONTRIBUTING.md).
