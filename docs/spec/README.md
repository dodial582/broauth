# BroAuth canonical specification candidate

This directory is a **source-bound Task021/022 candidate for explicit Git/PR review**. The human specification is `BROAUTH_MASTER_SPEC.md`; `registry/` carries machine-readable requirements, decisions, work graph, evidence, source coverage, requirement traceability, ownership, state, standards, glossary, task/result schemas and research queues. It describes current main `11dab01a999a0e8746de3b96702a3f963adf1ebe` (tree `git-tree:c15e1b06e414a1cb4fa9b6171baefa1ecd90e135`). Task 020 at `held-commit:a56b4ec4508423f678de1ce50bb574a9e7f425be` is HELD. Neither folder authorizes deployment, release, merge or product implementation.

Run `python3 -B scripts/spec/check_spec.py --check-remote` from this worktree. Before dispatch, add `--packet <packet.json>` to validate source/spec/bundle identity, references and unresolved-decision write gates; this launches no agent and grants no action authority. Run `python3 -B scripts/spec/test_check_spec.py` to prove the deliberate corruptions in `falsification_cases.json` are rejected. A validation report is in `registry/validation_report.json`; `preservation_report.json` records source/index/runtime identity comparisons and their limits. The checker uses only the Python standard library and Git, does not run services or modify source, and compares the 519-file coverage record to the canonical Git tree. It checks structural traceability and source identity; it cannot prove protocol conformance, implementation correctness, live availability, plan enforcement or external audit.

`SPEC_SHA256` is SHA-256 of UTF-8 bytes of `BROAUTH_MASTER_SPEC.md` after replacing the entire `SPEC_SHA256:` line with `SPEC_SHA256: PENDING\n`. This normalization avoids a self-referential digest. It is a content identity, not a cryptographic signature or trust anchor. The checker verifies it. The companion `bundle_manifest.json` binds the Markdown, registries and checker by file SHA-256 (excluding itself and the generated validation report to avoid a cycle). Task packets also require REGISTRY_BUNDLE_SHA256. Update this manifest with `python3 -B scripts/spec/update_bundle.py --write` after a reviewed edit. Git review must bind the spec and all registries to a reviewed commit after approval.

## Precedence and change control

1. Read-only current source and remote/runtime observations establish CURRENT facts; a prior report is historical evidence.
2. Source presence is not correctness; a passed test is not official conformance; a workflow conclusion is not release integrity.
3. Registry `state` is one of CURRENT, HELD, PROPOSED, REQUIRED, UNKNOWN. `implementation_status` has a separate closed vocabulary. No requirement is SATISFIED in this candidate.
4. OPEN and PROPOSED ADRs are questions, not implementation authorization. `work_dag.json` is a proposed dependency graph, not a launch order or work authorization.
5. A task packet must bind canonical SHA/tree and spec digest, exact owned paths, invariants, tests and falsification. Reject a stale base or path overlap; reconstruct accepted patches on the newest reviewed base.
6. Evidence ledger entries are append-only, time-bound and classified. Never replace historical test/release evidence with narrative. Preserve native command exits and artifact digests.
7. All external mutations require separate explicit authority; hundreds of agents do not remove the need for serial ownership of shared cryptographic, schema or protocol contracts.

## Scanner boundaries

`coverage.json` accounts for every tracked Git file by path and blob ID. Appendix A–F in the master spec contains the previous broad symbol, route, test, configuration, dependency, schema, workflow and deployment inventory. The checker repeats tree/path/blob, workspace, migration, workflow, test and action counts. Regex candidates, route strings and file maps do not establish compiler expansion, active features, live DB schema, all security semantics or external conformance. Unknowns remain in the master spec and current-state manifest.

No generated registry is a substitute for an independent review of the actual source line and the cited standards section. Duende comparator entries are checklist questions only; no BroAuth property follows from them.

## Task022 controls and evidence bounds

`external_completeness.json` requires all19 dimensions with closed classifications and explicit unknowns. `agent_control.json` requires all11 governance invariants. Structured result BASE and CHANGE bind immutable identity and patch scope. `--result`, `--packet` and `--controller-context` check records without integrating, dispatching, issuing leases or granting external authority. Identity inequality is not authenticated reviewer independence.

`--ci` checks canonical current source and the recorded HELD identity in a fresh checkout; it does not inspect the private unpushed HELD source/tests. Default local validation still requires the exact HELD branch/tree. Neither mode accepts HELD as CURRENT. Falsification is read-only by default; `--report <path>` explicitly writes a report. Original pre-amendment digests survive in `reference_catalog.json`.

Committed CI has no spec gate. The proposed read-only job needs narrow workflow scope authority before editing .github/workflows/ci.yml. Remote validation stays blocked until native execution. Typed/grouped human Git objects and catalog CI keys retain exact raw values and explicit evidence limits in registries; the existing reference guard is unchanged.
