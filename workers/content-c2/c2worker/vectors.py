"""Evaluate examples.fact-cases.json with this worker's checker (same case dispatch as the FACTS5-REVIEW harness; lexical policy only, wire=False)."""
import json
from pathlib import Path

from . import facts
from .jsonutil import jcs


def _default_ledger(schema_dir):
    cycle = json.loads(Path(schema_dir, 'examples.cycle.json').read_text(encoding='utf-8'))
    return cycle['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']


def evaluate_case(scanner, case, schema_dir):
    try:
        if 'JCS' in case:
            facts._need(jcs(json.loads(case['input'])) == case['JCS'])
            return 'PASS', None
        if 'code_points' in case:
            facts._need(len(case['output']) == case['code_points'])
            if 'utf8_bytes' in case:
                facts._need(len(case['output'].encode('utf-8')) == case['utf8_bytes'])
            if 'utf16_units' in case:
                facts._need(len(case['output'].encode('utf-16-le')) // 2 == case['utf16_units'])
            return 'PASS', None
        if 'ledger_kinds' in case:
            # the same token admissible as two kinds in the frozen ledger, no cue: the scanner must say ambiguous
            ledger = [{'id': 'F%d' % (i + 1), 'kind': k, 'canonical': facts.canonical(k, case['output']),
                       'aliases': [case['output']], 'name_type': None} for i, k in enumerate(case['ledger_kinds'])]
            scanner.check_field(case['output'], ledger)
            return 'PASS', None
        if 'evidence' in case and case['evidence']['kind'] != 'name':
            e = case['evidence']
            facts._need(facts.canonical(e['kind'], case['output']) == e['canonical'], 'FACT_NOT_IN_EVIDENCE')
            return 'PASS', None
        ledger = case.get('ledger', _default_ledger(schema_dir))
        if 'evidence' in case:
            ledger = [dict({'id': 'FV', 'kind': 'name'}, **case['evidence'])]
        scanner.check_field(case['output'], ledger, case.get('bindings'), case.get('field', '/text'), wire=False)
        return 'PASS', None
    except facts.FactRejected as e:
        return 'REJECT', e.code


def evaluate_all(schema_dir):
    scanner = facts.Scanner(facts.load_caps(schema_dir))
    data = json.loads(Path(schema_dir, 'examples.fact-cases.json').read_text(encoding='utf-8'))
    rows = []
    for case in data['cases'] + data['boundary_cases'] + data.get('new_cases', []):
        actual, code = evaluate_case(scanner, case, schema_dir)
        rows.append({'id': case['id'], 'expected': case['expect'], 'actual': actual, 'code': code})
    return rows
