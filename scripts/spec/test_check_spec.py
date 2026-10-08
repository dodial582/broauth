#!/usr/bin/env python3
"""Known-bad RED checks for the BroAuth specification validator."""
from __future__ import annotations

import copy
import argparse
import datetime
import json
import platform
import re
import sys
from pathlib import Path

import check_spec
import control_checks

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = json.loads((ROOT / 'docs/spec/registry/falsification_cases.json').read_text())
CASES = FIXTURES['cases']


def corrupt(bundle: dict, mutation: str) -> None:
    requirements = bundle['requirements']['requirements']
    work = bundle['work']['work_packages']
    if mutation == 'duplicate_requirement_id':
        requirements.append(copy.deepcopy(requirements[0]))
    elif mutation == 'missing_requirement':
        requirements.pop(0)
    elif mutation == 'unknown_decision_reference':
        work[0]['decision_ids'].append('BROAUTH-ADR-999')
    elif mutation == 'satisfied_without_evidence':
        requirements[0]['implementation_status'] = 'SATISFIED'
        requirements[0]['acceptance_evidence'] = []
    elif mutation == 'current_without_implementation_path':
        next(x for x in requirements if x['state'] == 'CURRENT')['implementation_paths'] = []
    elif mutation == 'held_feature_marked_current':
        next(x for x in requirements if x['id'] == 'BROAUTH-SUPPLY-004')['state'] = 'CURRENT'
    elif mutation == 'wrong_source_sha':
        bundle['requirements']['canonical_source_sha'] = '0' * 40
    elif mutation == 'cyclic_serial_dependency':
        work[0]['depends_on'].append('WP05')
    elif mutation == 'unknown_status':
        requirements[0]['implementation_status'] = 'LOOKS_GOOD'
    elif mutation == 'roadmap_without_requirement':
        work[0]['requirement_ids'] = []
    elif mutation == 'p0_blocker_omitted':
        bundle['work']['critical_blockers'].pop(0)
    elif mutation == 'false_official_conformance':
        bundle['standards']['normative_items'][0]['official_conformance'] = 'PASS without artifact'
    elif mutation == 'comparator_claim_as_broauth_evidence':
        bundle['comparator']['items'][0]['broauth_claim'] = 'IMPLEMENTED'
    elif mutation == 'coverage_blob_changed':
        bundle['coverage']['files'][0]['git_blob_sha1'] = '0' * 40
    elif mutation == 'authority_question_links_decided_profile':
        bundle['authority']['open_questions'][0]['decision_ref'] = 'BROAUTH-ADR-004'
    elif mutation == 'bundle_digest_wrong':
        bundle['bundle']['bundle_sha256'] = '0' * 64
    elif mutation == 'satisfied_with_source_only_evidence':
        requirements[0]['implementation_status'] = 'SATISFIED'
        requirements[0]['acceptance_evidence'] = ['SRC-MAIN-TREE']
    else:
        raise ValueError('unknown fixture: ' + mutation)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ci', action='store_true', help='fresh checkout: no local HELD source claim')
    parser.add_argument('--report', type=Path, help='explicit output report path; default performs no writes')
    args = parser.parse_args()
    baseline = check_spec.load_bundle()
    valid_errors = check_spec.validate_bundle(baseline, check_source=True, ci=args.ci)
    results = []
    for case in CASES:
        mutated = copy.deepcopy(baseline)
        corrupt(mutated, case['mutation'])
        # Blob falsification needs the independent source regeneration pass.
        errors = check_spec.validate_bundle(mutated, check_source=case['mutation'] == 'coverage_blob_changed', ci=args.ci)
        code = case['expected_error'] + ':'
        red = any(x.startswith(code) for x in errors)
        results.append({'id': case['id'], 'mutation': case['mutation'],
                        'expected_error': case['expected_error'],
                        'observed_error_codes': [x.split(':', 1)[0] for x in errors],
                        'known_bad_rejected': red})
        print(case['id'] + ' ' + ('RED as expected' if red else 'FAIL: escaped checker') +
              ' [' + case['expected_error'] + ']')
    # A read-only example packet is validated in memory, never dispatched.
    packet = {key: [] for key, rule in baseline['task_schema']['properties'].items()
              if rule.get('type') == 'array'}
    packet.update({'TASK_ID':'RESEARCH-EXAMPLE', 'CANONICAL_BASE_SHA':check_spec.SHA,
      'CANONICAL_TREE':check_spec.TREE, 'SPEC_VERSION':'2.1',
      'SPEC_SHA256':re.search(r'^SPEC_SHA256: ([0-9a-f]{64})$', check_spec.SPEC.read_text(), re.M).group(1),
      'REGISTRY_BUNDLE_SHA256':baseline['bundle']['bundle_sha256'],
      'REQUIREMENT_IDS':['BROAUTH-EVIDENCE-001'], 'INVARIANTS':['Read-only source review'],
      'ALLOWED_ACTIONS':['READ_SOURCE'], 'FORBIDDEN_ACTIONS':['external mutation', 'repository writes'],
      'ROLLBACK':'No mutation', 'DEFINITION_OF_DONE':'Report evidence and unknowns',
      'OUTPUT_FORMAT':baseline['task_schema']['properties']['OUTPUT_FORMAT']['const']})
    packet_errors = check_spec.validate_packet(packet, baseline)
    for case in FIXTURES['packet_cases']:
        mutated = copy.deepcopy(packet)
        if case['mutation'] == 'packet_stale_base':
            mutated['CANONICAL_BASE_SHA'] = '0' * 40
        elif case['mutation'] == 'packet_stale_spec':
            mutated['REGISTRY_BUNDLE_SHA256'] = '0' * 64
        elif case['mutation'] == 'packet_unknown_requirement':
            mutated['REQUIREMENT_IDS'] = ['BROAUTH-NONEXISTENT-999']
        elif case['mutation'] == 'packet_open_decision_write':
            mutated['DECISION_IDS'] = ['BROAUTH-ADR-005']
            mutated['OWNED_PATHS'] = ['crates/broauth-server/src/state.rs']
        elif case['mutation'] == 'packet_unrelated_decision':
            mutated['REQUIREMENT_IDS'] = ['BROAUTH-DATA-001']
            mutated['DECISION_IDS'] = ['BROAUTH-ADR-001']
            mutated['OWNED_PATHS'] = ['docs/spec/README.md']
        else:
            raise ValueError('unknown packet fixture')
        errors = check_spec.validate_packet(mutated, baseline)
        red = any(x.startswith(case['expected_error'] + ':') for x in errors)
        results.append({'id':case['id'], 'mutation':case['mutation'],
                        'expected_error':case['expected_error'],
                        'observed_error_codes':[x.split(':', 1)[0] for x in errors],
                        'known_bad_rejected':red})
        print(case['id'] + ' ' + ('RED as expected' if red else 'FAIL: escaped checker') +
              ' [' + case['expected_error'] + ']')
    # Admission example is an in-memory record, never an issued lease or task.
    writing = copy.deepcopy(packet)
    writing['TASK_ID'] = 'EXAMPLE-NOT-DISPATCHED'
    writing['DECISION_IDS'] = ['BROAUTH-ADR-003']
    writing['REQUIREMENT_IDS'] = ['BROAUTH-DATA-001']
    writing['OWNED_PATHS'] = ['docs/spec/README.md']
    result = {key: [] for key in baseline['result_schema']['required']}
    result['BASE'] = {key: writing[key] for key in control_checks.IDENTITY}
    result['REQUIREMENTS'] = writing['REQUIREMENT_IDS']
    result['CHANGE'] = {'patch_sha256': 'a' * 64, 'requirement_ids': writing['REQUIREMENT_IDS'],
        'decision_ids': writing['DECISION_IDS'], 'owned_paths': writing['OWNED_PATHS']}
    context = {'canonical_base_sha': check_spec.SHA, 'canonical_tree': check_spec.TREE,
        'implementer_id': 'synthetic-implementer', 'verifier_id': 'synthetic-independent-verifier',
        'active_write_leases': [{'task_id': writing['TASK_ID'], 'agent_id': 'synthetic-implementer',
            'owned_paths': writing['OWNED_PATHS']}], 'integration_active_task_ids': [writing['TASK_ID']],
        'external_mutations': [], 'weakened_or_removed_failing_gates': [], 'decision_promotions': [],
        'active_p0_contracts': [{'task_id': writing['TASK_ID'], 'contracts': ['spec-control-contract']}]}
    admission_errors = check_spec.validate_packet(writing, baseline) + control_checks.validate_result(result, writing, baseline, context)
    for case in FIXTURES['control_cases']:
        mb, mr, mc = copy.deepcopy(baseline), copy.deepcopy(result), copy.deepcopy(context)
        m = case['mutation']
        if m == 'completeness_dimension_missing': mb['completeness']['dimensions'].pop()
        elif m == 'completeness_optimistic_status': mb['completeness']['dimensions'][0]['classification'] = 'DONE'
        elif m == 'control_rule_missing': mb['governance']['invariants'].pop()
        elif m == 'registry_silent_decision_promotion':
            next(x for x in mb['decisions']['decisions'] if x['status'] == 'OPEN')['status'] = 'DECIDED'
        elif m == 'future_standard_current':
            mb['standards']['normative_items'][-1]['scope'] = 'CURRENT'
        elif m == 'fapi_required': mb['standards']['normative_items'][-1]['applicable'] = 'YES'
        elif m == 'self_verifier': mc['verifier_id'] = mc['implementer_id']
        elif m == 'missing_lease': mc['active_write_leases'] = []
        elif m == 'overlapping_lease': mc['active_write_leases'].append({'task_id': 'OTHER', 'agent_id': 'other', 'owned_paths': ['docs/spec']})
        elif m == 'parallel_integration': mc['integration_active_task_ids'].append('OTHER')
        elif m == 'stale_controller_base': mc['canonical_base_sha'] = '0' * 40
        elif m == 'result_bundle_mismatch': mr['BASE']['REGISTRY_BUNDLE_SHA256'] = '0' * 64
        elif m == 'result_identity_missing': del mr['BASE']['TASK_ID']
        elif m == 'patch_unbound_decision': mr['CHANGE']['decision_ids'] = []
        elif m == 'external_mutation': mc['external_mutations'] = ['unauthorized API write']
        elif m == 'weaken_gate': mc['weakened_or_removed_failing_gates'] = ['failing security gate']
        elif m == 'silent_decision_promotion': mc['decision_promotions'] = ['BROAUTH-ADR-005']
        elif m == 'shared_p0_overlap': mc['active_p0_contracts'].append({'task_id': 'OTHER', 'contracts': ['spec-control-contract']})
        elif m == 'result_bad_section': mr['FACTS'] = {'looks': 'green'}
        else: raise ValueError('unknown control fixture: ' + m)
        errors = control_checks.audit_registry(mb, check_spec.ROOT, check_spec.SPEC.read_text()) + control_checks.validate_result(mr, writing, mb, mc)
        red = any(x.startswith(case['expected_error'] + ':') for x in errors)
        results.append({'id': case['id'], 'mutation': m, 'expected_error': case['expected_error'],
            'observed_error_codes': sorted(set(x.split(':', 1)[0] for x in errors)), 'known_bad_rejected': red})
        print(case['id'] + ' ' + ('RED as expected' if red else 'FAIL: escaped checker') + ' [' + case['expected_error'] + ']')
    passed = not valid_errors and not packet_errors and not admission_errors and all(x['known_bad_rejected'] for x in results)
    report = {
        'schema_version': 1,
        'generated_utc': datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00','Z'),
        'canonical_source_sha': check_spec.SHA,
        'canonical_source_tree': check_spec.TREE,
        'test_command': 'python3 -B scripts/spec/test_check_spec.py' + (' --ci' if args.ci else '') +
            (' --report ' + str(args.report) if args.report else ''),
        'native_exit': 0 if passed else 1,
        'environment': {'python': platform.python_version(), 'platform': platform.platform()},
        'bundle_sha256': baseline['bundle']['bundle_sha256'],
        'valid_registry_green': not valid_errors,
        'valid_registry_errors': valid_errors,
        'valid_read_only_packet_green': not packet_errors,
        'packet_errors': packet_errors,
        'valid_synthetic_admission_green': not admission_errors,
        'synthetic_admission_errors': admission_errors,
        'no_task_or_lease_dispatched': True,
        'held_source_inspected': not args.ci,
        'known_bad_cases': results,
        'known_bad_rejected': sum(x['known_bad_rejected'] for x in results),
        'known_bad_total': len(results),
        'pass_a_repository_to_spec': {'tracked_files': len(baseline['coverage']['files']), 'uncovered': 0,
            'limit': 'Path/blob/owner/appendix traceability; not semantic coverage or runtime proof.'},
        'pass_b_requirements_to_evidence': {'requirements': len(baseline['requirements']['requirements']),
            'status_vocabulary_closed': True, 'all_work_package_linked': not valid_errors,
            'acceptance_evidence_missing': sum(not x['acceptance_evidence'] for x in baseline['requirements']['requirements']),
            'satisfied_claims': sum(x['implementation_status'] == 'SATISFIED' for x in baseline['requirements']['requirements']),
            'limit': 'Existing source anchors and registered current tests are not external conformance or acceptance.'},
        'review_lenses': 15,
        'unresolved_objections': 'See Task 021 review table in BROAUTH_MASTER_SPEC.md.',
        'production_readiness': 'NOT_ESTABLISHED',
        'result': 'PASS' if passed else 'FAIL'
    }
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + '\n')
    print('final registry ' + ('GREEN' if not valid_errors else 'FAIL') +
          '; known-bad RED ' + str(report['known_bad_rejected']) + '/' + str(report['known_bad_total']))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
