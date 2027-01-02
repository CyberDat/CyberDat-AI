#!/usr/bin/env python3
"""Let the staging network gate pass two kinds of official advisory. No network, no database.

  gate_patch.py check  --file GATE.php                 say what would change, change nothing
  gate_patch.py write  --file GATE.php --out NEW.php   write the patched copy beside it; the original is not touched

Only GET requests of our own client from the Cybersecurity commands (`cyberdat-content c2 ...`), and only to
1. an advisory of a project on GitHub: github.com/OWNER/REPO/security/advisories/GHSA-xxxx-xxxx-xxxx;
2. a CSAF file of CISA: raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/;
and the robots.txt of the two hosts. Which of them may be read for which CVE is decided by the plugin (source-domains.json, condition).
Everything else in the file stays byte for byte. A file without the known text is refused. The order with the other gate patches does
not matter.
"""
import argparse
import sys
from pathlib import Path

NEXT = '\n    // Owner-approved C2 branding'
HEAD, TAIL = '\n    // Cybersecurity: advisories of GitHub projects and the CSAF files of CISA, nothing else.', '\n    // End of GitHub and CISA advisories.'
BLOCK = HEAD + r"""
    if ($enrich && $c2caller && class_exists('WP_CLI', false) && array_slice(WP_CLI::get_runner()->arguments, 0, 2) === ['cyberdat-content', 'c2']
        && strtoupper($args['method'] ?? 'GET') === 'GET' && is_array($u) && ($u['scheme'] ?? '') === 'https'
        && !isset($u['user']) && !isset($u['pass']) && !isset($u['query']) && !isset($u['fragment']) && (!isset($u['port']) || $u['port'] === 443)
        && ((in_array($host, ['github.com', 'raw.githubusercontent.com'], true) && $path === '/robots.txt')
            || ($host === 'github.com' && preg_match('~^/[A-Za-z0-9-]+/(?!\.{1,2}/)[A-Za-z0-9._-]+/security/advisories/GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$~D', $path))
            || ($host === 'raw.githubusercontent.com' && preg_match('~^/cisagov/CSAF/develop/csaf_files/(?:IT|OT)/white/[0-9]{4}/[a-z0-9-]+\.json$~D', $path)))) {
        $c2allowed = true;
    }""" + TAIL


def patch(content):
    """(new content, changed?)"""
    if HEAD in content or TAIL in content:
        if content.count(BLOCK) != 1:
            raise ValueError('STAGING_SAFETY_BASE_DRIFT')
        return content, False
    if content.count(NEXT) != 1 or not all(name in content[:content.index(NEXT)] for name in ('$enrich =', '$c2caller =', '$c2allowed =', '$host', '$path', '$args', '$u')):
        raise ValueError('STAGING_SAFETY_BASE_DRIFT')
    return content.replace(NEXT, BLOCK + NEXT, 1), True


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('command', choices=('check', 'write'))
    a.add_argument('--file', type=Path, required=True)
    a.add_argument('--out', type=Path)
    o = a.parse_args()
    if o.command == 'write' and not o.out:
        a.error('--out is required for write')
    try:
        new, changed = patch(o.file.read_bytes().decode('utf-8'))
    except ValueError as error:
        print('STOP: %s' % error)
        return 1
    if not changed:
        print('Already patched.')
        return 0
    print('Changes: advisories of GitHub projects and the CSAF files of CISA for Cybersecurity')
    if o.command == 'write':
        if o.out.exists():
            print('STOP: %s exists already' % o.out)
            return 1
        o.out.write_bytes(new.encode('utf-8'))
        print('Written: %s' % o.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
