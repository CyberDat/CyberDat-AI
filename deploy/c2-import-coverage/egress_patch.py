#!/usr/bin/env python3
"""Let the staging network gate pass the vendor bulletins of source-domains/5 and the reports of the owner's investigation publishers. No network, no database.

  egress_patch.py check  --file GATE.php                 say whether the known clause is there, change nothing
  egress_patch.py write  --file GATE.php --out NEW.php   write the patched copy beside it; the original is not touched
  egress_patch.py clause                                 print the clause for a manual merge
  egress_patch.py list                                   print the addresses of the investigation publishers (INVESTIGATION-ADDRESSES.md)

The must-use plugin that blocks outgoing requests on staging has its own list of hosts (see ops/content-c2/
staging_egress_patch.py). A bulletin address that is only in the registry is still blocked there. This patch adds, for the
same three WP-CLI commands and the same tagged HTTPS GET, the exact host and path prefixes of the vendor bulletins and of the CVE Program records.
Everything else in the file stays byte for byte. A file without the known clause is refused.
A gate that this patch has opened before is brought up to the registry of today: only the list of vendor addresses inside the clause
changes, and only when everything around it is the known text and no address of the old list would be lost.
"""
import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location('gate', ROOT / 'ops/content-c2/staging_egress_patch.py')
GATE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GATE)


CURRENT_HOSTS = "&& in_array($host, ['msrc.microsoft.com', 'api.msrc.microsoft.com', 'drupal.org', 'www.drupal.org', 'classic.drupal.org', 'docs.vates.tech',\n            'www.mitel.com', 'trust.barracuda.com', 'support.pingidentity.com', 'security-advisory.acronis.com'], true)\n        && !str_contains($path, '%') && !str_contains($path, '\\\\')\n        && !preg_match('~/(?:\\.|\\.\\.)(?:/|$)~', $path)\n        && ($path === '/robots.txt' || !isset([\n                'www.mitel.com' => true, 'trust.barracuda.com' => true,\n                'support.pingidentity.com' => true, 'security-advisory.acronis.com' => true, 'classic.drupal.org' => true,\n            ][$host]) || (\n                ($host === 'classic.drupal.org' && preg_match('~^/sa-(?:core|contrib)-[0-9]{4}-[0-9]+/?$~D', $path))\n                || ($host === 'www.mitel.com' && str_starts_with($path, '/support/security-advisories/'))\n                || ($host === 'trust.barracuda.com' && str_starts_with($path, '/security/'))\n                || ($host === 'support.pingidentity.com' && str_starts_with($path, '/s/article/'))\n                || ($host === 'security-advisory.acronis.com' && str_starts_with($path, '/advisories/'))\n            ))\n        && ($host !== 'api.msrc.microsoft.com'\n            || preg_match('~^/(?:robots\\.txt|cvrf/v3\\.0/(?:updates/CVE-[0-9]{4}-[0-9]{4,}|cvrf/[0-9]{4}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)))$~D', $path))"
OLD_HOSTS = ('msrc.microsoft.com', 'api.msrc.microsoft.com', 'drupal.org', 'www.drupal.org', 'classic.drupal.org', 'docs.vates.tech', 'www.mitel.com', 'trust.barracuda.com', 'support.pingidentity.com', 'security-advisory.acronis.com')

def addresses():
    out = {}
    for e in json.loads((ROOT / 'schemas/content-agent-c2/identity/source-domains.json').read_text(encoding='utf-8'))['entries']:
        if e['role'] in ('vendor_advisory', 'cve_record') and 'condition' not in e:  # the two with a condition: deploy/topic-identity/gate_patch.py
            for host in e['hosts']:
                if host in OLD_HOSTS:
                    continue
                out.setdefault(host, []).extend(p for p in e['path_prefixes'] if p not in out.get(host, []))
    return dict(sorted(out.items()))


def publishers():
    """The feeds and articles of c2-investigation/1. The owner's list (a WordPress option) decides once it is saved; until then the
    publishers of the policy. So a publisher the owner adds is reachable without another patch, by the same commands and
    the same tagged GETs only, and one that is taken off the list is closed again."""
    rows = json.loads((ROOT / 'schemas/content-agent-c2/v2.5/investigation-policy.json').read_text(encoding='utf-8'))['publishers']
    known = ''.join("\n                ['feed' => '%s', 'article_prefix' => '%s']," % (p['feed'], p['article_prefix']) for p in rows)
    assert '\\' not in known
    return """ || (bool) array_filter( // c2-investigation/1, feeds and articles of the publishers in the owner's list only
            (array) (json_decode((string) (function_exists('get_option') ? get_option('cdca_c2_investigation_publishers', '') : ''), true)['publishers'] ?? [""" + known + """
            ]), static fn($p) => is_array($p) && (bool) array_filter([[$p['feed'] ?? '', true], [$p['article_prefix'] ?? '', false]], static function ($a) use ($host, $path) {
                $u = parse_url((string) $a[0]);
                return is_array($u) && ($u['scheme'] ?? '') === 'https' && ($u['host'] ?? '') === $host
                    && ($path === '/robots.txt' || ($a[1] ? $path === ($u['path'] ?? '/') : str_starts_with($path, $u['path'] ?? '#')));
            }))"""


def listing():
    """Every address the investigations need, for a person who opens them by hand somewhere else: host, robots.txt, the feed or sitemap, the articles."""
    rows = json.loads((ROOT / 'schemas/content-agent-c2/v2.5/investigation-policy.json').read_text(encoding='utf-8'))['publishers']
    out = ['# Addresses of the investigation publishers', '', 'Written by `egress_patch.py list` from `investigation-policy.json`. The patched gate opens exactly these: GET over HTTPS,',
           'the feed or sitemap at its full path, articles below their path, and `/robots.txt` of the same host.', '', '| Publisher | Host | Feed or sitemap | Articles |', '|---|---|---|---|']
    for p in rows:
        feed, articles = (u.split('/', 3) for u in (p['feed'], p['article_prefix']))
        out.append('| %s | %s | `/%s` | `/%s` |' % (p['name'], feed[2] if feed[2] == articles[2] else '%s, %s' % (feed[2], articles[2]), feed[3], articles[3]))
    hosts = sorted({u.split('/')[2] for p in rows for u in (p['feed'], p['article_prefix'])})
    return '\n'.join([*out, '', '%d hosts:' % len(hosts), '', '```text', *hosts, '```', ''])


HEAD, TAIL = '[ // c2-source-domains/5, vendor bulletins and CVE records only', "\n            ][$host] ?? []"
ROW = re.compile(r"\n                '([a-z0-9.-]+)' => \[('/[^'\\]*'(?:, '/[^'\\]*')*)\],")


def clause(rows=None):
    if rows is None:
        rows = ''.join("\n                '%s' => [%s]," % (h, ', '.join("'%s'" % p for p in ps)) for h, ps in addresses().items())
    assert '\\' not in rows
    denied = ', '.join("'%s'" % h for h in OLD_HOSTS)
    # Keep the whole current clause literally, including the MSRC and classic restrictions.
    # The old hosts cannot enter either new path, even through an owner-added publisher.
    new = "(!in_array($host, [" + denied + "], true) && strtoupper($args['method'] ?? 'GET') === 'GET' && ((bool) array_filter([ // c2-source-domains/5, vendor bulletins and CVE records only" + rows + "\n            ][$host] ?? [], static fn($prefix) => $path === '/robots.txt' || str_starts_with($path, $prefix))" + publishers() + "))"
    return "&& !str_contains($path, '%') && !str_contains($path, '\\\\')\n        && !preg_match('~/(?:\\.|\\.\\.)(?:/|$)~', $path)\n        && ((" + CURRENT_HOSTS[3:] + ") || " + new + ")"


def update(content):
    """The gate holds the clause of an older registry: its rows give way to the rows of today."""
    old = content.split(HEAD, 1)[-1].split(TAIL, 1)[0]
    if content.count(HEAD) != 1 or ROW.sub('', old) != '' or content.count(clause(old)) != 1:
        raise ValueError('STAGING_SAFETY_BASE_DRIFT')
    had = {(h, p) for h, ps in ROW.findall(old) for p in re.findall(r"'([^']*)'", ps)}
    now = {(h, p) for h, ps in addresses().items() for p in ps}
    if had == now:
        raise ValueError('ALREADY_PATCHED')
    if had - now:
        raise ValueError('GATE_HAS_OTHER_ADDRESSES: %s' % ', '.join(sorted(h + p for h, p in had - now)))
    print('New addresses: %s' % ', '.join(sorted(h + p for h, p in now - had)))
    return content.replace(clause(old), clause(), 1)


def patch(content):
    if 'c2-source-domains/5' in content:
        return update(content)
    if content.count(CURRENT_HOSTS) != 1:
        raise ValueError('STAGING_SAFETY_BASE_DRIFT')
    return content.replace(CURRENT_HOSTS, clause(), 1)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'write', 'clause', 'list'))
    a.add_argument('--file', type=Path)
    a.add_argument('--out', type=Path)
    o = a.parse_args()
    if o.command in ('clause', 'list'):
        print(clause() if o.command == 'clause' else listing().rstrip('\n'))
        return 0
    if not o.file or (o.command == 'write' and not o.out):
        a.error('--file is required, and --out for write')
    try:
        new = patch(o.file.read_bytes().decode('utf-8'))
    except ValueError as error:
        print('STOP: %s' % error)
        return 1
    if o.command == 'write':
        if o.out.exists():
            print('STOP: %s exists already' % o.out)
            return 1
        o.out.write_bytes(new.encode('utf-8'))
    print('The known clause is there.' if o.command == 'check' else 'Written: %s' % o.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
