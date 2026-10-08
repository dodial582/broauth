#!/usr/bin/env python3
"""Fail-closed structural checker for the source-bound BroAuth specification.

This checks identity, links, vocabulary, ownership and inventory. It does not
certify source behavior, protocol conformance, runtime health or a release.
"""
from __future__ import annotations

import argparse
import collections
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import update_bundle
import control_checks

ROOT = Path(__file__).resolve().parents[2]
REG = ROOT / 'docs/spec/registry'
SPEC = ROOT / 'docs/spec/BROAUTH_MASTER_SPEC.md'
SHA = '11dab01a999a0e8746de3b96702a3f963adf1ebe'
TREE = 'c15e1b06e414a1cb4fa9b6171baefa1ecd90e135'
HELD_SHA = 'a56b4ec4508423f678de1ce50bb574a9e7f425be'
HELD_TREE = '9e394b4c806164cd1212e7f18616a8a1e87d9240'
REQUIREMENT_STATUS = {'SATISFIED', 'PARTIAL', 'IMPLEMENTED_UNPROVED', 'BLOCKED', 'NOT_IMPLEMENTED', 'UNKNOWN'}
STATES = {'CURRENT', 'HELD', 'PROPOSED', 'REQUIRED', 'UNKNOWN'}
DECISION_STATUS = {'DECIDED', 'PROPOSED', 'OPEN', 'REJECTED'}
CONCURRENCY = {'SERIAL_P0', 'EXCLUSIVE_WRITE', 'PARALLEL_SAFE', 'READ_ONLY_RESEARCH', 'EXTERNAL_VALIDATION'}
# Explicit critical acceptance set: deletion from the data registry cannot silently erase a blocker.
CRITICAL = {
    'BROAUTH-SUPPLY-004', 'BROAUTH-SUPPLY-009', 'BROAUTH-TENANT-001',
    'BROAUTH-TENANT-003', 'BROAUTH-CRYPTO-006', 'BROAUTH-CRYPTO-007',
    'BROAUTH-CRYPTO-010', 'BROAUTH-CRYPTO-011', 'BROAUTH-OPS-001',
    'BROAUTH-CRYPTO-001', 'BROAUTH-OIDC-013', 'BROAUTH-DX-003',
    'BROAUTH-HA-004', 'BROAUTH-HA-003', 'BROAUTH-HA-005',
    'BROAUTH-HA-006', 'BROAUTH-PERF-003', 'BROAUTH-TEST-007',
}
FILES = {
    'requirements': 'requirements.json', 'decisions': 'decisions.json',
    'work': 'work_dag.json', 'evidence': 'evidence.json',
    'owners': 'ownership.json', 'coverage': 'coverage.json',
    'state': 'current_state.json', 'glossary': 'glossary.json',
    'standards': 'standards_matrix.json', 'comparator': 'duende_comparator.json',
    'success': 'product_success.json', 'lanes': 'integration_lanes.json',
    'browser': 'browser_profiles.json', 'authority': 'authority_model.json',
    'authz': 'authorization_model.json', 'tech': 'technology_gate.json',
    'safe': 'safe_parallel_queue.json', 'serial': 'serial_p0_queue.json',
    'inventory': 'inventory_summary.json', 'traceability': 'traceability.json',
    'bundle': 'bundle_manifest.json',
    'adoption': 'adoption_research.json',
    'preservation': 'preservation_report.json',
    'task_schema': 'agent_task_packet.schema.json',
    'result_schema': 'agent_result.schema.json',
    'ledger_schema': 'evidence_record.schema.json',
    'completeness': 'external_completeness.json',
    'governance': 'agent_control.json',
}
REQ_FIELDS = {'id', 'title', 'requirement', 'rationale', 'scope', 'state', 'priority',
              'security_critical', 'dependencies', 'standard_source',
              'implementation_status', 'implementation_paths', 'tests',
              'live_evidence', 'external_evidence', 'acceptance_criteria',
              'owner_subsystem', 'parallelization_class', 'risk_if_unmet',
              'acceptance_evidence', 'source_gap_anchors'}
ADR_FIELDS = {'decision_id', 'question', 'status', 'options', 'security_impact',
              'tenant_isolation_impact', 'scale_impact', 'availability_impact',
              'dx_impact', 'cost_impact', 'migration_impact', 'evidence',
              'rationale', 'dependencies', 'revisit_trigger', 'requirement_ids'}
WP_FIELDS = {'id', 'title', 'depends_on', 'concurrency_class', 'requirement_ids',
             'decision_ids', 'owned_paths_policy', 'read_only_dependencies',
             'preconditions', 'invariants', 'implementation_scope', 'tests',
             'falsification', 'rollback', 'definition_of_done',
             'execution_authorized'}


def git(*args: str) -> str:
    return subprocess.check_output(['git', '--no-optional-locks', *args], cwd=ROOT, text=True).strip()


def load_bundle() -> dict:
    return {key: json.loads((REG / path).read_text()) for key, path in FILES.items()}


def validate_packet(packet: dict, bundle: dict) -> list[str]:
    """Validate packet syntax plus immutable identities and registry references.

    A valid packet still needs a controller ownership lease and explicit action
    authority. This routine performs no dispatch or external mutation.
    """
    errors = []
    schema = bundle['task_schema']
    if not isinstance(packet, dict):
        return ['PACKET_SCHEMA: packet must be an object']
    if set(packet) != set(schema['required']):
        errors.append('PACKET_SCHEMA: required/unknown fields differ')
    for key, rule in schema['properties'].items():
        if key not in packet:
            continue
        value = packet[key]
        if rule.get('type') == 'string':
            if not isinstance(value, str) or not value or \
               ('pattern' in rule and re.fullmatch(rule['pattern'], value) is None):
                errors.append('PACKET_SCHEMA: invalid ' + key)
        elif rule.get('type') == 'array':
            if not isinstance(value, list) or any(not isinstance(x, str) or not x for x in value):
                errors.append('PACKET_SCHEMA: invalid ' + key)
            elif len(value) != len(set(value)) or len(value) < rule.get('minItems', 0):
                errors.append('PACKET_SCHEMA: duplicate/empty ' + key)
        if 'const' in rule and value != rule['const']:
            errors.append('PACKET_SCHEMA: wrong ' + key)
    if errors:
        return errors
    if packet['CANONICAL_BASE_SHA'] != SHA or packet['CANONICAL_TREE'] != TREE:
        errors.append('PACKET_STALE_BASE: canonical source identity differs')
    spec = SPEC.read_text()
    digest = re.search(r'^SPEC_SHA256: ([0-9a-f]{64})$', spec, re.M)
    if packet['SPEC_VERSION'] != '2.1' or not digest or packet['SPEC_SHA256'] != digest.group(1) or \
       packet['REGISTRY_BUNDLE_SHA256'] != bundle['bundle']['bundle_sha256']:
        errors.append('PACKET_STALE_SPEC: document/registry identity differs')
    reqset = {x['id'] for x in bundle['requirements']['requirements']}
    decisions = {x['decision_id']: x for x in bundle['decisions']['decisions']}
    if not set(packet['REQUIREMENT_IDS']) <= reqset:
        errors.append('PACKET_UNKNOWN_REQUIREMENT: no such requirement')
    if not set(packet['DECISION_IDS']) <= set(decisions):
        errors.append('PACKET_UNKNOWN_DECISION: no such decision')
    for path in packet['OWNED_PATHS']:
        if path.startswith('/') or '..' in Path(path).parts or any(c in path for c in '*?[]'):
            errors.append('PACKET_OWNERSHIP: owned paths must be exact repository-relative paths')
    if packet['OWNED_PATHS'] and any(decisions[d]['status'] in {'OPEN', 'PROPOSED'}
                                    for d in packet['DECISION_IDS'] if d in decisions):
        errors.append('PACKET_OPEN_DECISION_WRITE: unresolved ADR cannot authorize implementation')
    if packet['OWNED_PATHS']:
        related = {rid for did in packet['DECISION_IDS'] if did in decisions
                   for rid in decisions[did]['requirement_ids']}
        if not packet['DECISION_IDS'] or not set(packet['REQUIREMENT_IDS']) <= related:
            errors.append('PACKET_DECISION_REQUIREMENT: writing requirements need relevant decision bindings')
    return errors


def cycles(graph: dict[str, list[str]]) -> list[str]:
    visited: set[str] = set()
    active: set[str] = set()
    found: list[str] = []
    def visit(node: str) -> None:
        if node in active:
            found.append(node)
            return
        if node in visited or node not in graph:
            return
        active.add(node)
        for nxt in graph[node]:
            visit(nxt)
        active.remove(node)
        visited.add(node)
    for node in graph:
        visit(node)
    return found


def source_inventory() -> tuple[dict[str, str], dict[str, int]]:
    """Regenerate Git-path/blob counts independently from serialized coverage."""
    entries = {}
    for line in git('ls-tree', '-r', SHA).splitlines():
        left, path = line.split('\t', 1)
        entries[path] = left.split()[2]
    # Source is read only. Candidate counts have explicit regex/manifest limits.
    files = sorted(entries)
    cargo = tomllib.loads((ROOT / 'Cargo.toml').read_text())
    tests = 0
    ignored = 0
    for f in files:
        if not f.endswith('.rs'):
            continue
        lines = (ROOT / f).read_text(errors='replace').splitlines()
        for i, line in enumerate(lines):
            if re.search(r'#\[(?:sqlx::test|tokio::test|test|wasm_bindgen_test|async_std::test)(?:\(|\])', line):
                block = '\n'.join(lines[i:i + 18])
                if re.search(r'(?:async\s+)?fn\s+(\w+)', block):
                    tests += 1
                    ignored += bool(re.search(r'#\[ignore', block))
    action_re = re.compile(r'^\s*-?\s*uses:\s*([^\s#]+)', re.M)
    actions = sum(len(action_re.findall((ROOT / f).read_text())) for f in files if f.startswith('.github/workflows/'))
    counts = {
        'files': len(files), 'workspace': len(cargo['workspace']['members']),
        'migrations': len([f for f in files if re.match(r'crates/broauth-server/migrations/\d+.*\.sql$', f)]),
        'workflows': len([f for f in files if f.startswith('.github/workflows/')]),
        'actions': actions, 'tests': tests, 'ignored_tests': ignored,
        'docs': len([f for f in files if f.endswith('.md')]),
        'fuzz': len([f for f in files if '/fuzz_targets/' in f]),
    }
    return entries, counts


def validate_bundle(b: dict, *, check_source: bool = True, ci: bool = False) -> list[str]:
    errors: list[str] = []
    def bad(code: str, message: str) -> None:
        errors.append(code + ': ' + message)
    document = SPEC.read_text()
    errors.extend(control_checks.audit_registry(b, ROOT, document))
    rmeta = b['requirements']; req = rmeta['requirements']
    if len(req) != 136:
        bad('REQUIREMENT_COUNT', 'Task021/022 registry must contain exactly 136 entries')
    ids = [x.get('id') for x in req]
    reqset = set(ids)
    if len(ids) != len(reqset): bad('DUPLICATE_REQ', 'requirement IDs are not unique')
    document_ids = set(re.findall(r'\bBROAUTH-(?:[A-Z]+)-\d{3}\b', document))
    # ADR IDs are matched separately, not requirements.
    document_ids = {x for x in document_ids if not x.startswith('BROAUTH-ADR-')}
    if not document_ids <= reqset:
        bad('MISSING_REQ', 'IDs in the human spec absent from registry: ' + ', '.join(sorted(document_ids - reqset)[:8]))
    if rmeta.get('canonical_source_sha') != SHA or rmeta.get('canonical_source_tree') != TREE:
        bad('SOURCE_SHA_MISMATCH', 'requirements snapshot source differs from canonical base')
    if b['state'].get('canonical_main') != {'sha': SHA, 'tree': TREE,
          'remote_ref_verified_by': ['git ls-remote origin refs/heads/main', 'GET /repos/dodial582/broauth/git/ref/heads/main']}:
        bad('SOURCE_SHA_MISMATCH', 'current-state canonical main differs')
    for key in ['decisions', 'work', 'owners', 'coverage', 'evidence', 'inventory']:
        if b[key].get('canonical_source_sha') != SHA:
            bad('SOURCE_SHA_MISMATCH', key + ' source differs')
    if b['coverage'].get('canonical_source_tree') != TREE:
        bad('SOURCE_SHA_MISMATCH', 'coverage tree differs')
    if b['state']['held_task020'].get('sha') != HELD_SHA or b['state']['held_task020'].get('tree') != HELD_TREE:
        bad('HELD_IDENTITY', 'held candidate identity differs')
    if b['state']['held_task020'].get('status') != 'HELD' or not b['state']['held_task020'].get('not_in_main'):
        bad('HELD_MARKED_CURRENT', 'Task 020 must remain held')
    if b['requirements'].get('status_vocabulary') != sorted(REQUIREMENT_STATUS) and set(b['requirements'].get('status_vocabulary', [])) != REQUIREMENT_STATUS:
        bad('STATUS_VOCABULARY', 'requirement status vocabulary differs')
    if set(b['requirements'].get('state_vocabulary', [])) != STATES:
        bad('STATE_VOCABULARY', 'requirement state vocabulary differs')
    evidence_ids = {x['evidence_id'] for x in b['evidence']['entries']}
    evidence_by_id = {x['evidence_id']: x for x in b['evidence']['entries']}
    for x in req:
        rid = x.get('id', '?')
        missing = REQ_FIELDS - x.keys()
        if missing: bad('REQ_FIELDS', rid + ' lacks ' + ','.join(sorted(missing)))
        if not re.fullmatch(r'BROAUTH-[A-Z]+-\d{3}', rid): bad('REQ_ID', str(rid))
        if x.get('implementation_status') not in REQUIREMENT_STATUS:
            bad('UNKNOWN_STATUS', rid + ' has unrecognized implementation status')
        if x.get('state') not in STATES: bad('UNKNOWN_STATE', rid + ' has unrecognized state')
        if x.get('scope') not in {'CURRENT', 'TARGET'} or \
           x.get('scope') != ('CURRENT' if x.get('state') == 'CURRENT' else 'TARGET'):
            bad('SCOPE_MISMATCH', rid + ' scope/state differ')
        if x.get('priority') not in {'P0', 'P1', 'P2'}: bad('UNKNOWN_PRIORITY', rid)
        if x.get('parallelization_class') not in CONCURRENCY: bad('UNKNOWN_CLASS', rid)
        if not isinstance(x.get('security_critical'), bool): bad('SECURITY_BOOL', rid)
        if not x.get('requirement') or not x.get('rationale') or not x.get('acceptance_criteria'):
            bad('REQ_CONTENT', rid)
        for dep in x.get('dependencies', []):
            if dep not in reqset: bad('UNKNOWN_REQ_REFERENCE', rid + ' -> ' + dep)
        for e in x.get('live_evidence', []) + x.get('external_evidence', []) + x.get('acceptance_evidence', []):
            if e not in evidence_ids: bad('UNKNOWN_EVIDENCE', rid + ' -> ' + e)
        if x.get('implementation_status') == 'SATISFIED' and not x.get('acceptance_evidence'):
            bad('SATISFIED_MISSING_EVIDENCE', rid)
        if x.get('implementation_status') == 'SATISFIED':
            for reference in x.get('acceptance_evidence', []):
                e = evidence_by_id.get(reference, {})
                if e.get('accepted') is not True or rid not in e.get('acceptance_for', []) or \
                   e.get('source_sha') != SHA or e.get('native_exit') != 0 or \
                   e.get('kind') not in {'TEST_EVIDENCE', 'LIVE_EVIDENCE', 'DECISION'} or \
                   not re.fullmatch(r'[0-9a-f]{64}', e.get('immutable_artifact_sha256') or ''):
                    bad('SATISFIED_INVALID_EVIDENCE', rid + ' lacks source-bound accepted criteria/artifact proof')
        if x.get('state') == 'CURRENT' and not x.get('implementation_paths'):
            bad('CURRENT_MISSING_PATH', rid)
        if rid == 'BROAUTH-SUPPLY-004' and x.get('state') != 'HELD':
            bad('HELD_MARKED_CURRENT', rid + ' durable set is not main')
    if cycles({x['id']: x.get('dependencies', []) for x in req}): bad('REQ_DEPENDENCY_CYCLE', 'requirement DAG cyclic')
    decisions = b['decisions']['decisions']; decision_ids = [x.get('decision_id') for x in decisions]
    if len(decisions) != 30:
        bad('DECISION_COUNT', 'Task021/022 registry must contain exactly 30 entries')
    if len(decision_ids) != len(set(decision_ids)): bad('DUPLICATE_DECISION', 'ADR IDs repeat')
    decision_set = set(decision_ids)
    for x in decisions:
        did = x.get('decision_id', '?')
        if ADR_FIELDS - x.keys(): bad('ADR_FIELDS', did + ' misses required dimensions')
        if x.get('status') not in DECISION_STATUS: bad('UNKNOWN_ADR_STATUS', did)
        if not x.get('options'): bad('ADR_OPTIONS', did)
        for rid in x.get('requirement_ids', []) + x.get('dependencies', []):
            if rid not in reqset: bad('UNKNOWN_REQ_REFERENCE', did + ' -> ' + rid)
    packages = b['work']['work_packages']; wpids = [x.get('id') for x in packages]
    if len(wpids) != len(set(wpids)): bad('DUPLICATE_WP', 'work-package IDs repeat')
    wpset = set(wpids)
    assigned = set()
    for x in packages:
        wid = x.get('id', '?')
        if WP_FIELDS - x.keys(): bad('WP_FIELDS', wid)
        if x.get('concurrency_class') not in CONCURRENCY: bad('UNKNOWN_CLASS', wid)
        if x.get('execution_authorized') is not False: bad('UNAUTHORIZED_WORK', wid)
        if not x.get('requirement_ids'): bad('ROADMAP_WITHOUT_REQ', wid)
        for rid in x.get('requirement_ids', []):
            assigned.add(rid)
            if rid not in reqset: bad('UNKNOWN_REQ_REFERENCE', wid + ' -> ' + rid)
        for did in x.get('decision_ids', []):
            if did not in decision_set: bad('UNKNOWN_DECISION_REFERENCE', wid + ' -> ' + did)
        for dep in x.get('depends_on', []):
            if dep not in wpset: bad('UNKNOWN_WP_REFERENCE', wid + ' -> ' + dep)
    if cycles({x['id']: x.get('depends_on', []) for x in packages}):
        bad('SERIAL_DEPENDENCY_CYCLE', 'work DAG cyclic')
    if reqset - assigned: bad('UNASSIGNED_REQ', ', '.join(sorted(reqset - assigned)[:8]))
    trace = b['traceability']['entries']
    if b['traceability'].get('canonical_source_sha') != SHA or \
       {x.get('requirement_id') for x in trace} != reqset or len(trace) != len(req):
        bad('TRACEABILITY_IDS', 'pass-B requirement set differs')
    indexed = {x['requirement_id']: x for x in trace}
    for x in req:
        t = indexed.get(x['id'])
        if t is None:
            continue
        expected_packages = sorted(y['id'] for y in packages if x['id'] in y.get('requirement_ids', []))
        if t.get('state') != x['state'] or t.get('scope') != x['scope'] or \
           t.get('implementation_status') != x['implementation_status'] or \
           t.get('source_or_gap_anchors') != x['source_gap_anchors'] or \
           t.get('current_implementation_paths') != (x['implementation_paths'] if x['state'] == 'CURRENT' else []) or \
           t.get('live_evidence_ids') != x['live_evidence'] or \
           t.get('external_evidence_ids') != x['external_evidence'] or \
           t.get('acceptance_evidence_ids') != x['acceptance_evidence'] or \
           t.get('work_package_ids') != expected_packages:
            bad('TRACEABILITY_DRIFT', x['id'])
    declared = [x['requirement_id'] for x in b['work']['critical_blockers']]
    if len(declared) != len(set(declared)): bad('DUPLICATE_P0_BLOCKER', 'critical blockers repeat')
    if set(declared) != CRITICAL or not CRITICAL <= assigned:
        bad('P0_BLOCKER_UNMAPPED', 'critical blocker list or roadmap assignment incomplete')
    for x in b['safe']['tasks']:
        if x.get('concurrency_class') != 'READ_ONLY_RESEARCH' or x.get('owned_paths'):
            bad('UNSAFE_PARALLEL', x['id'])
        for rid in x.get('requirement_ids', []):
            if rid not in reqset: bad('UNKNOWN_REQ_REFERENCE', x['id'] + ' -> ' + rid)
    expected_serial = {x['id'] for x in packages if x.get('concurrency_class') == 'SERIAL_P0'}
    if set(b['serial']['work_package_ids']) != expected_serial: bad('SERIAL_QUEUE', 'serial queue disagrees with DAG')
    if b['safe']['execution_authorized'] or b['serial']['execution_authorized']:
        bad('UNAUTHORIZED_WORK', 'queues are research/design, not dispatch authority')
    for x in b['standards']['normative_items']:
        if not all(x.get(k) is not None for k in ['standard', 'section', 'requirement', 'applicable', 'implementation', 'test', 'status', 'source_url']):
            bad('STANDARD_FIELDS', x['id'])
        if x.get('official_conformance') is not None: bad('FALSE_CONFORMANCE', x['id'])
        for rid in x.get('requirement_ids', []):
            if rid not in reqset: bad('UNKNOWN_REQ_REFERENCE', x['id'] + ' -> ' + rid)
    for x in b['comparator']['items']:
        if x.get('broauth_claim') != 'NONE_FROM_COMPARATOR': bad('COMPARATOR_AS_EVIDENCE', x['id'])
        for rid in x['requirement_ids']:
            if rid not in reqset: bad('UNKNOWN_REQ_REFERENCE', x['id'] + ' -> ' + rid)
    for key, rows, field in [('success', b['success']['metrics'], 'requirement_ids'), ('lanes', b['lanes']['lanes'], 'requirement_ids'), ('browser', b['browser']['profiles'], 'requirement_ids')]:
        for x in rows:
            for rid in x[field]:
                if rid not in reqset: bad('UNKNOWN_REQ_REFERENCE', key + ' ' + x['id'] + ' -> ' + rid)
    provider_ids = {x['id'] for x in b['adoption']['provider_baselines']}
    adoption_fields = {'user_problem', 'competitor_baseline_ids', 'broauth_proposal',
        'measurable_advantage', 'engineering_cost', 'operational_cost',
        'security_tradeoff', 'test', 'adoption_metric', 'requirement_ids'}
    for idea in b['adoption']['ideas']:
        if adoption_fields - idea.keys() or idea.get('state') != 'PROPOSED':
            bad('ADOPTION_CONTRACT', idea.get('id', '?'))
        if not set(idea.get('competitor_baseline_ids', [])) <= provider_ids or \
           not set(idea.get('requirement_ids', [])) <= reqset:
            bad('ADOPTION_REFERENCE', idea.get('id', '?'))
    terms = b['glossary']['terms']
    if len({x['id'] for x in terms}) != len(terms): bad('DUPLICATE_TERM', 'term IDs repeat')
    if len(b['authority']['entities']) != 16 or b['authority']['current_main_multi_authority'] is not False:
        bad('AUTHORITY_MODEL', 'target entities/main separation violated')
    decision_by_id = {x['decision_id']: x for x in decisions}
    for question in b['authority']['open_questions']:
        decision = decision_by_id.get(question.get('decision_ref'))
        if question.get('status') != 'OPEN' or decision is None or decision.get('status') != 'OPEN' or \
           question.get('implementation_authorized') is not False:
            bad('AUTHORITY_DECISION', question.get('id', '?') + ' must link an OPEN, unauthorized ADR')
    if b['authz']['selection_status'] != 'OPEN_REQUIREMENTS_AND_WORKLOAD':
        bad('AUTHZ_PREMATURE_DECISION', 'policy engine selected without workload')
    # Task packet/result/ledger schemas must require the complete closed contract.
    packet_required = {'TASK_ID','CANONICAL_BASE_SHA','CANONICAL_TREE','SPEC_VERSION','SPEC_SHA256',
      'REGISTRY_BUNDLE_SHA256',
      'REQUIREMENT_IDS','DECISION_IDS','OWNED_PATHS','READ_ONLY_DEPENDENCIES','PRECONDITIONS',
      'INVARIANTS','ALLOWED_ACTIONS','FORBIDDEN_ACTIONS','TESTS','FALSIFICATION',
      'RUNTIME_TESTS','EXTERNAL_EVIDENCE','ROLLBACK','DEFINITION_OF_DONE','OUTPUT_FORMAT'}
    result_required = {'FACTS','BASE','REQUIREMENTS','CHANGE','INVARIANTS','FALSIFICATION','TESTS',
      'RUNTIME_EVIDENCE','EXTERNAL_EVIDENCE','DEPENDENCIES','RISKS','UNKNOWN','NEXT'}
    ledger_required = {'task_id','source_sha','source_tree','command','native_exit','artifact_digest',
      'environment','timestamp_utc','requirement_ids','known_bad_falsification','external_result','evidence_class'}
    for key, required in [('task_schema', packet_required), ('result_schema', result_required), ('ledger_schema', ledger_required)]:
        if set(b[key].get('required', [])) != required or b[key].get('additionalProperties') is not False:
            bad('SCHEMA_CONTRACT', key)
    if b['task_schema']['properties']['OUTPUT_FORMAT'].get('const') != list(result_required) and \
       b['task_schema']['properties']['OUTPUT_FORMAT'].get('const') != [
        'FACTS','BASE','REQUIREMENTS','CHANGE','INVARIANTS','FALSIFICATION','TESTS',
        'RUNTIME_EVIDENCE','EXTERNAL_EVIDENCE','DEPENDENCIES','RISKS','UNKNOWN','NEXT']:
        bad('SCHEMA_CONTRACT', 'task output sections differ')
    # Document digest uses a fixed placeholder for the self-referential line.
    match = re.search(r'^SPEC_SHA256: ([0-9a-f]{64})$', document, re.M)
    if not match:
        bad('SPEC_DIGEST', 'missing/invalid digest line')
    else:
        normalized = document[:match.start()] + 'SPEC_SHA256: PENDING' + document[match.end():]
        if hashlib.sha256(normalized.encode()).hexdigest() != match.group(1):
            bad('SPEC_DIGEST', 'document digest does not match normalized content')
    header = [line.split(':', 1)[0] for line in document.splitlines()[:9]]
    if header != ['DOCUMENT_VERSION','GENERATED_UTC','EVIDENCE_CUTOFF','REPOSITORY',
                  'CANONICAL_SOURCE_SHA','CANONICAL_SOURCE_TREE','SPEC_SHA256','MATURITY','PRODUCT_MISSION']:
        bad('SPEC_HEADER', 'document header contract differs')
    if 'CANONICAL_SOURCE_SHA: ' + SHA not in document or 'CANONICAL_SOURCE_TREE: git-tree:' + TREE not in document:
        bad('SOURCE_SHA_MISMATCH', 'human header differs')
    if not all(x in document for x in decision_set) or not all(x in document for x in wpset):
        bad('HUMAN_LINKAGE', 'ADR/work package not located in human spec')
    if b['bundle'] != update_bundle.compute():
        bad('BUNDLE_DIGEST', 'companion file set/content differs from bound spec bundle')
    preservation = b['preservation']
    if preservation.get('new_tracked_source_changes') or preservation.get('new_index_changes') or \
       preservation.get('docker_container_ids_same') is not True or \
       preservation.get('docker_image_mount_start_changes') or \
       not all(all(x['matches_historical_preserved_checkpoint'].values())
               for x in preservation['worktrees'].values()):
        bad('PRESERVATION_FAILED', 'preserved source/index/runtime snapshot differs')
    # Data-only structural pass can be falsified without Git. Production check additionally
    # regenerates the source tree independently and catches stale/altered source records.
    if check_source:
        try:
            if git('rev-parse', SHA + '^{tree}') != TREE or git('rev-parse', 'refs/remotes/origin/main') != SHA:
                bad('SOURCE_SHA_MISMATCH', 'local Git source or origin/main moved')
            # A private, unpushed HELD branch cannot be fetched by a CI checkout.
            # CI validates its immutable recorded identity/state, never claims its
            # source/tests were inspected. The local full check requires the ref.
            if not ci:
                if git('rev-parse', 'hardening/durable-release-set^{commit}') != HELD_SHA or \
                   git('rev-parse', 'hardening/durable-release-set^{tree}') != HELD_TREE:
                    bad('HELD_IDENTITY', 'local held branch moved')
            source, counts = source_inventory()
        except (subprocess.CalledProcessError, OSError, KeyError, ValueError) as exc:
            bad('INVENTORY_ERROR', type(exc).__name__)
            source, counts = {}, {}
        registered = b['coverage']['files']
        paths = [x['path'] for x in registered]
        if len(paths) != len(set(paths)) or set(paths) != set(source):
            bad('COVERAGE_PATHS', 'registered paths differ from canonical Git tree')
        owner_patterns = b['owners']['subsystems']
        owner_by_id = {x['subsystem_id']: x for x in owner_patterns}
        for owner in owner_patterns:
            if not owner.get('requirement_ids') or not set(owner['requirement_ids']) <= reqset or \
               not set(owner.get('decision_ids', [])) <= decision_set:
                bad('OWNER_REFERENCES', owner['subsystem_id'])
        for x in registered:
            path = x['path']
            if x.get('git_blob_sha1') != source.get(path): bad('COVERAGE_BLOB', path)
            full = ROOT / path
            try:
                raw = full.readlink().as_posix().encode() if full.is_symlink() else full.read_bytes()
                blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
                if blob != source.get(path):
                    bad('SOURCE_CONTENT_DRIFT', path + ' differs from bound canonical source')
            except OSError:
                bad('SOURCE_CONTENT_DRIFT', path + ' missing/unreadable')
            owners = [o['subsystem_id'] for o in owner_patterns if any(fnmatch.fnmatchcase(path, p) for p in o['path_patterns'])]
            if not owners or x.get('subsystems') != owners or x.get('classification') not in {'COVERED','OUT_OF_SCOPE_WITH_REASON','UNKNOWN'}:
                bad('COVERAGE_OWNER', path)
            primary = owner_by_id.get(x.get('primary_subsystem'), {})
            if x.get('requirement_ids') != primary.get('requirement_ids') or \
               x.get('decision_ids') != primary.get('decision_ids'):
                bad('COVERAGE_REFERENCES', path + ' ownership/requirement/decision mapping differs')
            if path not in document: bad('COVERAGE_HUMAN', path)
        for x in req:
            if x.get('state') == 'CURRENT':
                for path in x.get('implementation_paths', []):
                    if path not in source and not any(p.startswith(path.rstrip('/') + '/') for p in source):
                        bad('CURRENT_MISSING_PATH', x['id'] + ' -> ' + path)
            for path in x.get('source_gap_anchors', []):
                if path not in source and not any(p.startswith(path.rstrip('/') + '/') for p in source):
                    bad('MISSING_SOURCE_ANCHOR', x['id'] + ' -> ' + path)
        listed = b['inventory']['counts']
        for key in ['files','workspace','migrations','workflows','actions','tests','docs','fuzz']:
            if counts.get(key) != listed.get(key): bad('INVENTORY_COUNT', key + ': regenerated/listed mismatch')
        if counts.get('ignored_tests') != 38: bad('INVENTORY_COUNT', 'ignored Rust test candidates changed')
    # No secret values are ever printed; only category and line are emitted.
    for category, pattern in [
        ('PRIVATE_PEM', r'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'),
        ('AGE_IDENTITY', r'AGE-SECRET-KEY-1[0-9A-Z]{20,}'),
        ('GITHUB_TOKEN', r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b'),
        ('AWS_KEY', r'\bAKIA[0-9A-Z]{16}\b'),
    ]:
        for match in re.finditer(pattern, document):
            bad('POSSIBLE_SECRET', category + ' at document line ' + str(document.count('\n', 0, match.start()) + 1))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='machine-readable result')
    parser.add_argument('--check-remote', action='store_true', help='verify live origin/main with read-only git ls-remote')
    parser.add_argument('--packet', type=Path, help='validate an immutable task packet; no agent is launched')
    parser.add_argument('--ci', action='store_true', help='validate current source in a fresh CI checkout; HELD local source remains unverified')
    parser.add_argument('--result', type=Path, help='validate result against --packet and --controller-context; no integration occurs')
    parser.add_argument('--controller-context', type=Path, help='controller evidence/leases for result admission')
    args = parser.parse_args()
    try:
        bundle = load_bundle()
        errors = validate_bundle(bundle, ci=args.ci)
        if args.packet:
            errors.extend(validate_packet(json.loads(args.packet.read_text()), bundle))
        if args.result:
            if not args.packet or not args.controller_context:
                errors.append('RESULT_CONTEXT: --packet and --controller-context are required')
            else:
                errors.extend(control_checks.validate_result(json.loads(args.result.read_text()),
                    json.loads(args.packet.read_text()), bundle,
                    json.loads(args.controller_context.read_text())))
        if args.check_remote:
            remote = git('ls-remote', 'origin', 'refs/heads/main').split()
            if not remote or remote[0] != SHA:
                errors.append('REMOTE_BASE_MOVED: live origin/main differs; stop dispatch and rebaseline')
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        errors = ['LOAD_OR_SCHEMA_ERROR: ' + type(exc).__name__ + ' ' + str(exc)]
    summary = {'status':'PASS' if not errors else 'FAIL',
               'source_sha': SHA, 'source_tree': TREE,
               'validation_scope': 'CI_CURRENT_SOURCE_HELD_IDENTITY_ONLY' if args.ci else 'LOCAL_CURRENT_AND_HELD_SOURCE',
               'held_source_inspected': not args.ci,
               'requirements': len(bundle['requirements']['requirements']) if 'bundle' in locals() else None,
               'decisions': len(bundle['decisions']['decisions']) if 'bundle' in locals() else None,
               'work_packages': len(bundle['work']['work_packages']) if 'bundle' in locals() else None,
               'covered_files': len(bundle['coverage']['files']) if 'bundle' in locals() else None,
               'live_remote_freshness': 'CHECKED' if args.check_remote else 'NOT_CHECKED',
               'errors': errors}
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print('spec check ' + summary['status'] + ': ' + str(summary['requirements']) +
              ' requirements, ' + str(summary['decisions']) + ' decisions, ' +
              str(summary['work_packages']) + ' packages, ' + str(summary['covered_files']) + ' source files')
        for error in errors:
            print(error)
    return 0 if not errors else 1


if __name__ == '__main__':
    sys.exit(main())
