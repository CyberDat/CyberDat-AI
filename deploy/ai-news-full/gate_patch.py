#!/usr/bin/env python3
"""Let the staging network gate pass what this package reads. No network, no database.

  gate_patch.py check  --file GATE.php                 say what would change, change nothing
  gate_patch.py write  --file GATE.php --out NEW.php   write the patched copy beside it; the original is not touched
  gate_patch.py list                                   print the addresses of AI News

Two things, both only for tagged HTTPS GET requests of our own client from WP-CLI:
1. the vendor bulletins of Cybersecurity (deploy/c2-import-coverage/egress_patch.py), when the gate has an older list;
2. AI News: the commands `cyberdat-content ai-collect` and `cyberdat-content ai-check-sources` may read the addresses of
   resources/ainews/sources.json and nothing else; the commands of Cybersecurity get none of them.
Everything else in the file stays byte for byte. A file without the known text is refused.
"""
import argparse
import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('egress', ROOT / 'deploy/c2-import-coverage/egress_patch.py')
EGRESS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(EGRESS)
COMMANDS = ("['cyberdat-content', 'ai-collect']", "['cyberdat-content', 'ai-check-sources']")
LIST_HEAD = '&& in_array(WP_CLI::get_runner()->arguments, ['
NEXT = '\n    // Owner-approved C2 branding'
HEAD, TAIL = '\n    // AI News: its two commands read the addresses of resources/ainews/sources.json and nothing else.', '\n    // End of AI News.'


def addresses():
    """{host: [rules]}: "=/path?query" is one address, "/path/" everything below it."""
    out = {}
    for s in json.loads((ROOT / 'wp-content/plugins/cyberdat-content/resources/ainews/sources.json').read_text(encoding='utf-8'))['sources']:
        pages = s['prefix'] if s.get('text', 'page') == 'page' and s['kind'] != 'github' else []
        for url, exact in [(s['url'], True), *((p, False) for p in [*pages, s.get('follow', '')] if p)]:
            u = urlsplit(url)
            assert u.scheme == 'https' and (exact or (url.endswith('/') and not u.query)) and not set(url) & set("'\\$"), url
            rule = ('=' if exact else '') + u.path + ('?' + u.query if u.query else '')
            if rule not in out.setdefault(u.hostname, []):
                out[u.hostname].append(rule)
    return dict(sorted(out.items()))


def block():
    rows = ''.join("\n                '%s' => [%s]," % (h, ', '.join("'%s'" % r for r in rules)) for h, rules in addresses().items())
    return HEAD + """
    if (class_exists('WP_CLI', false) && in_array(WP_CLI::get_runner()->arguments, [""" + ', '.join(COMMANDS) + """], true)) {
        $c2allowed = $enrich && $c2caller && strtoupper($args['method'] ?? 'GET') === 'GET' && is_array($u) && ($u['scheme'] ?? '') === 'https'
            && !isset($u['user']) && !isset($u['pass']) && !isset($u['fragment']) && (!isset($u['port']) || $u['port'] === 443)
            && !str_contains($path, '%') && !str_contains($path, '\\\\') && !preg_match('~/(?:\\.|\\.\\.)(?:/|$)~', $path)
            && (bool) array_filter([""" + rows + """
            ][$host] ?? [], static fn($rule) => (!isset($u['query']) && $path === '/robots.txt') || ($rule[0] === '='
                ? substr($rule, 1) === $path . (isset($u['query']) ? '?' . $u['query'] : '')
                : !isset($u['query']) && str_starts_with($path, $rule) && $path !== $rule));
    }""" + TAIL


def patch(content):
    """(new content, what changed)"""
    done = []
    try:
        content = EGRESS.patch(content)
        done.append('the vendor addresses of Cybersecurity')
    except ValueError as error:
        if str(error) != 'ALREADY_PATCHED':
            raise
    if HEAD in content or TAIL in content:
        if content.count(HEAD) != 1 or content.count(TAIL) != 1 or content.index(HEAD) > content.index(TAIL) or not all(c in content for c in COMMANDS):
            raise ValueError('STAGING_SAFETY_BASE_DRIFT')
        a, b = content.index(HEAD), content.index(TAIL) + len(TAIL)
        if content[a:b] != block():
            content = content[:a] + block() + content[b:]
            done.append('the addresses of AI News')
    else:
        listed = EGRESS.GATE.NEW_COMMAND
        if content.count(listed) != 1 or content.count(NEXT) != 1 or content.count(LIST_HEAD) != 1 or content.index(listed) > content.index(NEXT) \
                or not all(name in content[:content.index(NEXT)] for name in ('$enrich =', '$c2caller =', '$c2allowed =', '$host', '$path', '$args')):
            raise ValueError('STAGING_SAFETY_BASE_DRIFT')
        more = ''.join('\n            %s,' % c for c in COMMANDS)
        content = content.replace(listed, listed.replace('\n        ], true)', more + '\n        ], true)'), 1).replace(NEXT, block() + NEXT, 1)
        done.append('the two commands and the addresses of AI News')
    return content, done


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'write', 'list'))
    a.add_argument('--file', type=Path)
    a.add_argument('--out', type=Path)
    o = a.parse_args()
    if o.command == 'list':
        for host, rules in addresses().items():
            print('%-34s%s' % (host, '  '.join(rules)))
        return 0
    if not o.file or (o.command == 'write' and not o.out):
        a.error('--file is required, and --out for write')
    try:
        new, done = patch(o.file.read_bytes().decode('utf-8'))
    except ValueError as error:
        print('STOP: %s' % error)
        return 1
    if not done:
        print('Already patched.')
        return 0
    print('Changes: ' + '; '.join(done))
    if o.command == 'write':
        if o.out.exists():
            print('STOP: %s exists already' % o.out)
            return 1
        o.out.write_bytes(new.encode('utf-8'))
        print('Written: %s' % o.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
