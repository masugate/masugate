# MasuGate documentation

This map is for the `0.1.1` research-preview release. It uses stable product and
code names; it does not describe private migration history.

For the conceptual overview, interactive OpenClaw walkthrough, and project
updates, visit the [MasuGate website](https://masugate.github.io/). Return to the
[repository overview](../README.md) for the source checkout and local demo.

## Reader and researcher path

- [Concepts](concepts.md) explains declared policy state, protected execution,
  pending resolution, receipts, and PSS.
- [Architecture](architecture.md) shows the component and trust boundaries.
- [Governed action walkthrough](governed-action-walkthrough.md) traces one
  declared action through the implementation.
- [Time-aware policies](time-aware-policies.md) follows one $50 vendor transfer
  from business hours to rolling budgets, delayed review, and reservation.
- [Claims and limitations](claims-and-limitations.md) states the ten recorded
  affirmative claims, their premises and required evidence, and the seven
  guarantees expressly excluded from the release boundary.
- [PSS correction record](pss-v0.1.1-correction.md) records the v0.1.1
  serializability correction and the re-measurement boundary for prior data.

## Artifact reviewer path

- [Review MasuGate](../REVIEWING.md) offers bounded 15-, 30-, and 60-minute
  review paths and defines what counts as an independent reproduction.
- [Independent reproductions](reproductions/README.md) records the status and
  report template for the two requested clean, non-author runs.
- [Artifact evaluation](artifact-evaluation.md) gives the review checklist.
- [Release engineering](release-engineering.md) explains the release archive,
  clean-consumer, and container reproducibility controls.
- [Protected connector worker](protected-worker.md) explains the local worker
  artifact, closed bootstrap, and containment check.
- [Reproduction](reproduction.md) distinguishes the required local tier from
  optional credentialed service checks.
- [Expected results](expected-results.md) explains success, `SKIPPED`, and
  failure outcomes.
- [Troubleshooting](troubleshooting.md) lists common environment failures
  without redefining a failed gate as success.

## Developer and extender path

- [Code map](code-map.md) points to every included top-level component.
- [Extending MasuGate](extending-masugate.md) describes the bounded extension
  surfaces.
- [Bounded event history for policy](event-history-provider.md) documents the
  experimental, opt-in PostgreSQL provider, its three fixed transfer views,
  evidence model, activation warm-up, and current limits.
- [Event-history provider implementation plan](event-history-provider-plan.md)
  records implemented work, remaining delivery phases, and acceptance gates;
  it is not a `0.1.1` release commitment.
- [Event-history provider threat model](event-history-threat-model.md) records
  the authority, consistency, retention, and abuse boundaries for that work.
- [Testing](testing.md) describes the checks available in this candidate.
- [Framework adapters](framework-adapters.md), the [CrewAI adapter profile](adapters/crewai.md),
  [Protocol](protocol.md), and [Connectors](connectors.md) describe their public contracts.

Version: `0.1.1` (research preview). Next: [Concepts](concepts.md).
