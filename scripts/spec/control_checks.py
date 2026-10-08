"""Structural controls for reviewed task/result records; never dispatches work.

The integration controller and independent reviewer must supply truthful records.
These checks do not authenticate operators or implement a distributed lease store.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

DIMENSIONS = (
    'REPOSITORY', 'STANDARDS', 'AUTHENTICATION', 'CRYPTOGRAPHY',
    'AUTHORIZATION', 'TENANCY', 'THREAT MODEL', 'DATA', 'HA/DR',
    'SUPPLY CHAIN', 'OPERATIONS', 'PERFORMANCE/ECONOMICS', 'DX',
    'MIGRATION', 'PRIVACY/COMPLIANCE', 'ACCESSIBILITY/LOCALIZATION',
    'SUPPORT', 'PRODUCT/ADOPTION', 'MULTI-AGENT GOVERNANCE',
)
RULES = (
    'EXCLUSIVE_WRITE_LEASE', 'NO_OVERLAPPING_IMPLEMENTATION_OWNERSHIP',
    'INDEPENDENT_VERIFIER', 'SERIAL_INTEGRATION', 'REJECT_STALE_BASE',
    'IMMUTABLE_RESULT_BINDING', 'PATCH_REQUIREMENT_DECISION_BINDING',
    'SEPARATE_EXTERNAL_AUTHORITY', 'NO_GATE_WEAKENING',
    'NO_SILENT_DECISION_PROMOTION', 'SERIAL_SHARED_P0_CONTRACT',
)
IDENTITY = ('TASK_ID', 'CANONICAL_BASE_SHA', 'CANONICAL_TREE', 'SPEC_VERSION',
            'SPEC_SHA256', 'REGISTRY_BUNDLE_SHA256')


def audit_registry(bundle: dict, root, document: str) -> list[str]:
    errors = []
    audit = bundle['completeness']
    rows = audit.get('dimensions', [])
    reqids = {x['id'] for x in bundle['requirements']['requirements']}
    if len(rows) != len(DIMENSIONS) or {x.get('dimension') for x in rows} != set(DIMENSIONS):
        errors.append('COMPLETENESS_DIMENSIONS: missing, duplicate or extra dimension')
    for row in rows:
        if row.get('classification') not in {'COVERED', 'OUT_OF_SCOPE', 'EXPLICIT_UNKNOWN'}:
            errors.append('COMPLETENESS_STATUS: ' + str(row.get('dimension')))
        if not row.get('rationale') or not row.get('remaining_unknowns'):
            errors.append('COMPLETENESS_CONTENT: rationale and explicit limits required')
        if not row.get('requirement_ids') or not set(row['requirement_ids']) <= reqids:
            errors.append('COMPLETENESS_REQUIREMENTS: absent/unknown requirement')
        for anchor in row.get('anchors', []):
            if not (root / anchor).is_file():
                errors.append('COMPLETENESS_ANCHOR: ' + anchor)
        if not row.get('anchors') or row.get('human_section', '') not in document:
            errors.append('COMPLETENESS_ANCHOR: document linkage missing')
    rules = bundle['governance'].get('invariants', [])
    if len(rules) != len(RULES) or {x.get('id') for x in rules} != set(RULES):
        errors.append('AGENT_CONTROL_RULES: complete closed invariant set required')
    for rule in rules:
        if rule.get('required') is not True or not rule.get('acceptance') or \
           not rule.get('enforcement_limit') or not rule.get('falsification'):
            errors.append('AGENT_CONTROL_RULES: weak or undocumented invariant')
    if bundle['governance'].get('execution_authorized') is not False:
        errors.append('UNAUTHORIZED_WORK: governance is not dispatch authority')
    approved = bundle['governance'].get('approved_decision_states', {})
    actual = {x['decision_id']: x['status'] for x in bundle['decisions']['decisions']}
    if approved != actual:
        errors.append('DECISION_STATE_DRIFT: ADR status changes require separately approved evidence')
    for item in bundle['standards']['normative_items']:
        if item.get('scope') not in {'CURRENT', 'TARGET'} or \
           item.get('feature_state') not in {'CURRENT_PARTIAL', 'PROPOSED', 'REQUIRED', 'UNKNOWN'} or \
           not item.get('verified_utc') or not item.get('publication_status'):
            errors.append('STANDARD_SCOPE: current/target/publication binding required')
        if item.get('feature_state') == 'PROPOSED' and \
           (item.get('scope') != 'TARGET' or item.get('implementation') != 'NONE_CURRENT'):
            errors.append('FUTURE_STANDARD_AS_CURRENT: ' + item.get('id', '?'))
    names = {x.get('standard') for x in bundle['standards']['normative_items']}
    mandatory = {'RFC 9700', 'RFC 9449', 'RFC 9807', 'RFC 9591', 'RFC 10017',
                 'WebAuthn Level 3', 'RFC 7643', 'RFC 7644', 'FAPI 2.0 Security Profile'}
    if not mandatory <= names:
        errors.append('STANDARD_REQUIRED_SET: authoritative registry incomplete')
    fapi = next((x for x in bundle['standards']['normative_items']
                 if x.get('standard') == 'FAPI 2.0 Security Profile'), {})
    if fapi.get('applicable') != 'OPTIONAL_FUTURE_PROFILE' or fapi.get('scope') != 'TARGET':
        errors.append('FAPI_NOT_OPTIONAL: no product decision requires this profile')
    return errors


def overlaps(left: str, right: str) -> bool:
    return left == right or left.startswith(right.rstrip('/') + '/') or \
        right.startswith(left.rstrip('/') + '/')


def validate_result(result: dict, packet: dict, bundle: dict, context: dict) -> list[str]:
    """Reject unsafe integration records. Does not trust them as live evidence."""
    errors = []
    def bad(code, message):
        errors.append(code + ': ' + message)
    schema = bundle['result_schema']
    if not isinstance(result, dict) or set(result) != set(schema['required']):
        return ['RESULT_SCHEMA: missing or unknown result section']
    for key in set(schema['required']) - {'BASE', 'CHANGE'}:
        if not isinstance(result[key], list) or any(not isinstance(x, str) for x in result[key]):
            bad('RESULT_SCHEMA', key + ' must contain strings')
    base = result.get('BASE')
    change = result.get('CHANGE')
    if not isinstance(base, dict) or set(base) != set(IDENTITY):
        return ['RESULT_BINDING: exact task/base/tree/spec/bundle fields required']
    if any(base.get(key) != packet.get(key) for key in IDENTITY):
        bad('RESULT_BINDING', 'result identities differ from immutable task packet')
    if result.get('REQUIREMENTS') != packet.get('REQUIREMENT_IDS'):
        bad('PATCH_BINDING', 'result requirement section differs from packet')
    if base.get('CANONICAL_BASE_SHA') != context.get('canonical_base_sha') or \
       base.get('CANONICAL_TREE') != context.get('canonical_tree'):
        bad('RESULT_STALE_BASE', 'controller current canonical base differs')
    if not isinstance(change, dict) or set(change) != {'patch_sha256', 'requirement_ids', 'decision_ids', 'owned_paths'}:
        return errors + ['PATCH_BINDING: closed immutable patch record required']
    if not re.fullmatch(r'[0-9a-f]{64}', change.get('patch_sha256', '')):
        bad('PATCH_BINDING', 'patch artifact content hash required')
    for field, key in [('requirement_ids', 'REQUIREMENT_IDS'), ('decision_ids', 'DECISION_IDS'), ('owned_paths', 'OWNED_PATHS')]:
        if change.get(field) != packet.get(key):
            bad('PATCH_BINDING', field + ' differs from packet')
    writing = bool(packet.get('OWNED_PATHS'))
    if writing and (not change.get('requirement_ids') or not change.get('decision_ids')):
        bad('PATCH_BINDING', 'implementation needs requirement and decision IDs')
    decisions = {x['decision_id']: x for x in bundle['decisions']['decisions']}
    if writing and any(decisions.get(d, {}).get('status') != 'DECIDED' for d in change.get('decision_ids', [])):
        bad('DECISION_PROMOTION', 'only explicitly decided contracts can authorize implementation')
    related = {rid for did in change.get('decision_ids', [])
               for rid in decisions.get(did, {}).get('requirement_ids', [])}
    if writing and not set(change.get('requirement_ids', [])) <= related:
        bad('PATCH_BINDING', 'patch requirements are unrelated to its decision IDs')
    for path in change.get('owned_paths', []):
        if not path or path.startswith('/') or '..' in PurePosixPath(path).parts or any(c in path for c in '*?[]'):
            bad('LEASE_PATH', 'exact repository-relative owned path required')
    implementer, verifier = context.get('implementer_id'), context.get('verifier_id')
    if not implementer or not verifier or implementer == verifier:
        bad('INDEPENDENT_VERIFIER', 'named verifier must differ from implementation agent')
    leases = context.get('active_write_leases', [])
    mine = [x for x in leases if x.get('task_id') == packet['TASK_ID'] and x.get('agent_id') == implementer]
    if writing and (len(mine) != 1 or mine[0].get('owned_paths') != packet['OWNED_PATHS']):
        bad('EXCLUSIVE_LEASE', 'one controller-issued exclusive path-set lease required')
    for i, left in enumerate(leases):
        for right in leases[i + 1:]:
            if any(overlaps(a, b) for a in left.get('owned_paths', []) for b in right.get('owned_paths', [])):
                bad('OVERLAPPING_LEASE', 'active implementation ownership overlaps')
    active = context.get('integration_active_task_ids', [])
    if active != [packet['TASK_ID']]:
        bad('SERIAL_INTEGRATION', 'exactly this one task may be integrating')
    if context.get('external_mutations'):
        bad('EXTERNAL_AUTHORITY', 'external mutations require a separately authorized task and scope')
    if context.get('weakened_or_removed_failing_gates'):
        bad('GATE_WEAKENING', 'a failing gate cannot be weakened or removed to gain green')
    if context.get('decision_promotions'):
        bad('DECISION_PROMOTION', 'OPEN/PROPOSED changes need a separate decision record and approval')
    contracts = context.get('active_p0_contracts', [])
    for i, left in enumerate(contracts):
        for right in contracts[i + 1:]:
            if left.get('task_id') != right.get('task_id') and set(left.get('contracts', [])) & set(right.get('contracts', [])):
                bad('SHARED_P0_CONTRACT', 'cryptography/schema/shared-protocol contracts may not overlap')
    return errors
