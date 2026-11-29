"""Differential check: this worker's c2-facts/3 checker vs the VPS PHP checker on the same inputs.

  python tools/diff_vps_php.py <dir with VPS error.php, unicode.php, facts.php, data/unicode-15.1.json> [extra.json ...]

The PHP files come from the VPS branch (not part of this branch); they are run in the pinned offline WordPress image
(docker, --network none). extra.json files add cases [{"id", "text", "ledger"?}] (for example model outputs).
Prints each disagreement (decision or code) and a summary; exit 1 if any disagreement.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from c2worker import facts  # noqa: E402
from c2worker.schemas import Schemas  # noqa: E402

IMAGE = 'wordpress@sha256:bb954f75881438923ce702aa48d360a2a45f66ff3b4a1e45aac4876d5c007676'

EXTRA_FACTS = [
    {'id': 'F20', 'kind': 'number', 'canonical': '8.1|scalar', 'aliases': ['8.1'], 'name_type': None},
    {'id': 'F21', 'kind': 'version', 'canonical': '3.4.2', 'aliases': ['3.4.2'], 'name_type': None},
    {'id': 'F22', 'kind': 'number', 'canonical': '12|ms', 'aliases': ['12 ms'], 'name_type': None},
    {'id': 'F23', 'kind': 'number', 'canonical': '30|percent', 'aliases': ['30%'], 'name_type': None},
    {'id': 'F24', 'kind': 'name', 'canonical': 'acmeflow gateway', 'aliases': ['Acmeflow Gateway'], 'name_type': 'product'},
    {'id': 'F25', 'kind': 'cve', 'canonical': 'CVE-2099-12345', 'aliases': ['CVE-2099-12345'], 'name_type': None},
    {'id': 'F26', 'kind': 'date', 'canonical': 'year:2026', 'aliases': ['2026'], 'name_type': None},
]

HANDWRITTEN = [
    'The advisory lists 12 servers.', 'The advisory lists 12 systems and 12 sites.', 'The advisory lists 12 seconds.',
    'Latency was 12 ms.', 'Latency was 12 ms on average.', 'The patch affects 30% of hosts.', 'The patch affects 30 percent.',
    'The patch affects 30 percentage points.', 'The score is CVSS 8.1.', 'The score is 8.1.', 'Update to version 3.4.2 now.',
    'Update to 3.4.2 now.', 'Update to v3.4.2.', 'Acmeflow Gateway is affected.', 'The Acmeflow Gateway service is affected.',
    'acmeflow gateway is affected.', 'The product Acmeflow Gateway is affected.', 'The vendor released a fix.',
    'The vendor.', 'The vendor, Northstar Labs, released a fix.', 'Northstar Labs released VectorGate version 1.2.0.',
    'APIs are exposed.', 'The service exposes APIs.', 'The CVEs are listed.', 'Check URLs and IoCs.', 'Use API endpoints.',
    'Note: Users should update.', 'Note: users should update.', 'Users should update - Northstar Labs advises it.',
    'This is a zero-day flaw.', 'This is a previously unknown flaw.', 'A single request is enough.', 'One request is enough.',
    'The first release is affected.', 'A second issue exists.', 'The 1990s were different.', 'Use SHA256 hashes.',
    'Run it on x86 machines.', 'The fix arrived in 2026.', 'The fix arrived in 2027.', 'It was published on 2026-11-25.',
    'It was published on 25 November 2026.', 'It was published on Nov. 25, 2026.', 'It was published on November 25th, 2026.',
    'It was published on 2026-11-25T00:00:00Z.', 'The flaw is CVE-2099-12345.', 'The flaw is cve-2099-12345.',
    'The flaw is CVE-2099-1234.', 'Northstar Labs\u2019 advisory is short.', "Northstar Labs's advisory is short.",
    'The advisory is short. Northstar Labs is cited.', 'The advisory is short.Northstar Labs is cited.',
    'Attackers can read files outside the export directory.', 'An unauthenticated remote attacker can read files.',
    'Path traversal (CWE-22) is the weakness.', 'The weakness is CWE-22.', 'The weakness is a CWE entry.',
    'The JSON API over HTTPS uses TLS.', 'The DDoS and DoS risks are low.', 'Ddos risk is low.', 'Monday and May are fine.',
    'I think so.', 'The advisory mentions Acme.', 'Acme Corp released a fix.', 'The model performs well.',
    'The researcher reported it.', 'Researchers reported it.', 'The company said so.', 'Companies said so.',
    'It is called by the parser.', 'The function named export is affected.', '@admin reported it.',
    'Email admin@example.invalid for details.', 'Twelve deployments are affected.', 'twelve deployments are affected.',
    'Twelve-hundred deployments are affected.', 'Twenty one deployments are affected.', 'one hundred and twelve hosts.',
    'The 12th deployment failed.', 'The 12nd deployment failed.', '-12 is negative.', '+12 is positive.', 'The value 12.00 is fine.',
    'The value 1,000 is fine.', 'The value 1,5 is wrong.', '$12 was paid.', 'USD 12 was paid.', 'usd 12 was paid.', '12 USD was paid.',
    '12 KB were sent.', '12 kb were sent.', '12 bytes were sent.', 'It took 12 hours.', 'It took 12 minutes.', 'It took twelve ms.',
    'It took twelve seconds.', 'Several hosts and half the fleet.', 'It happened today.', 'Clé Labs shipped it.',
    'The Northstar\u00a0Labs advisory.', 'Northstar Labs and VectorGate are listed.', 'Northstar Labs, VectorGate and Acmeflow Gateway.',
    'The Gateway is affected.', 'Gateway is affected.', 'Gateway Security is affected.', 'The Arc of Hope shipped.',
    'Update now!\nNorthstar Labs advises it.', 'Update now\nNorthstar Labs advises it.', 'Recommendations:\n- update to version 3.4.2\n- review logs',
    'Recommendations:\n- Update to version 3.4.2\n- Review logs', '- Update to version 3.4.2.\n- Review logs.',
    'Version 3.4.2 fixes it.', 'Release 3.4.2 fixes it.', 'In version 1.2 the flaw was fixed.', 'In 1.2 the flaw was fixed.',
    'The fix is in v1.2.', 'VectorGate 1.2.0 fixes it.', 'VectorGate-1.2.0 fixes it.', 'The e-mail gateway is affected.',
    'Northstar Labs-signed packages.', 'Pre-release builds are affected.', 'Its CVSS score is high.', 'Its CVSS v3.1 score is 8.1.',
]


def corpus(schema_dir, extra_files):
    cycle = json.loads(Path(schema_dir, 'examples.cycle.json').read_text(encoding='utf-8'))
    base = cycle['claim_response']['job']['input']['evidence_snapshot']['fact_ledger'] + EXTRA_FACTS
    cases = []
    data = json.loads(Path(schema_dir, 'examples.fact-cases.json').read_text(encoding='utf-8'))
    for c in data['cases'] + data['boundary_cases'] + data.get('new_cases', []):
        if 'output' not in c or 'JCS' in c or 'code_points' in c or 'ledger_kinds' in c:
            continue
        if 'evidence' in c and c['evidence']['kind'] != 'name':
            continue
        ledger = c.get('ledger', cycle['claim_response']['job']['input']['evidence_snapshot']['fact_ledger'])
        if 'evidence' in c:
            ledger = [dict({'id': 'FV', 'kind': 'name'}, **c['evidence'])]
        cases.append({'id': c['id'], 'text': c['output'], 'ledger': ledger, 'bindings': c.get('bindings'), 'field': c.get('field', '/text')})
    for i, t in enumerate(HANDWRITTEN):
        cases.append({'id': 'W%03d' % (i + 1), 'text': t, 'ledger': base, 'bindings': None, 'field': '/text'})
    for path in extra_files:
        for c in json.loads(Path(path).read_text(encoding='utf-8')):
            cases.append({'id': c['id'], 'text': c['text'], 'ledger': c.get('ledger', base), 'bindings': None, 'field': '/text'})
    return cases


def run_python(cases, schema_dir):
    sc = facts.Scanner(facts.load_caps(schema_dir))
    out = {}
    for c in cases:
        try:
            spans = sc.check_field(c['text'], c['ledger'], c['bindings'], c['field'])
            out[c['id']] = ('PASS', None, [[a, b] for a, b, _k, _i in spans])
        except facts.FactRejected as e:
            out[c['id']] = ('REJECT', e.code, None)
    return out


def run_php(cases, php_dir, schema_dir):
    with tempfile.TemporaryDirectory() as d:
        Path(d, 'cases.json').write_text(json.dumps(cases, ensure_ascii=False), encoding='utf-8')
        Path(d, 'caps.json').write_bytes(Path(schema_dir, 'caps.json').read_bytes())
        runner = Path(php_dir, 'run.php')
        cmd = ['docker', 'run', '--rm', '--network', 'none', '-v', str(Path(php_dir).resolve()) + ':/vps:ro', '-v', d + ':/in:ro',
               '--entrypoint', 'php', IMAGE, '/vps/' + runner.name, '/in/cases.json', '/in/caps.json']
        res = subprocess.run(cmd, capture_output=True, env=dict(__import__('os').environ, MSYS_NO_PATHCONV='1'))
        if res.returncode != 0:
            raise SystemExit('php failed: ' + res.stderr.decode('utf-8', 'replace')[:2000])
        return {r['id']: (r['actual'], r['code'], r.get('spans')) for r in json.loads(res.stdout.decode('utf-8'))}


def main(argv):
    schema_dir = Schemas().dir
    cases = corpus(schema_dir, argv[2:])
    py, php = run_python(cases, schema_dir), run_php(cases, argv[1], schema_dir)
    diff = []
    for c in cases:
        a, b = py[c['id']], php[c['id']]
        if a[:2] != b[:2] or (a[0] == 'PASS' and a[2] != b[2]):
            diff.append((c['id'], c['text'], a, b))
    for d in diff:
        print('DIFF %s %r worker=%s vps=%s' % (d[0], d[1], d[2][:2], d[3][:2]))
    print(json.dumps({'cases': len(cases), 'agree': len(cases) - len(diff), 'disagree': len(diff)}))
    return 1 if diff else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
