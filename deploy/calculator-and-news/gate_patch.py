#!/usr/bin/env python3
"""Let the staging network gate pass the CVE search of the CVSS Calculator. No network, no database.

  gate_patch.py check  --file GATE.php                 say what would change, change nothing
  gate_patch.py write  --file GATE.php --out NEW.php   write the patched copy beside it; the original is not touched

Only GET requests tagged `cyberdat_cvss_lookup` (inc/cvss-lookup.php of the theme), and only to two forms of address, both made from a
CVE number: the record of the CVE Program and the record of NVD. Everything else in the file stays byte for byte. A file without the
known text is refused. The order with deploy/ai-news-full/gate_patch.py does not matter.
"""
import argparse
import sys
from pathlib import Path

NEXT = '\n    // Owner-approved C2 branding'
HEAD, TAIL = '\n    // CVSS Calculator: the two official records of one CVE number, nothing else.', '\n    // End of CVSS Calculator.'
BLOCK = HEAD + r"""
    if (($args['cyberdat_cvss_lookup'] ?? false) === true && strtoupper($args['method'] ?? 'GET') === 'GET' && is_array($u) && ($u['scheme'] ?? '') === 'https'
        && !isset($u['user']) && !isset($u['pass']) && !isset($u['port']) && !isset($u['fragment'])
        && (($host === 'raw.githubusercontent.com' && !isset($u['query']) && preg_match('~^/CVEProject/cvelistV5/main/cves/(1999|2\d{3})/(\d{1,9})xxx/CVE-\1-\2\d{3}\.json$~D', $path))
            || ($host === 'services.nvd.nist.gov' && $path === '/rest/json/cves/2.0' && preg_match('~^cveId=CVE-(?:1999|2\d{3})-\d{4,12}$~D', $u['query'] ?? '')))) {
        $c2allowed = true;
    }""" + TAIL


def patch(content):
    """(new content, changed?)"""
    if HEAD in content or TAIL in content:
        if content.count(BLOCK) != 1:
            raise ValueError('STAGING_SAFETY_BASE_DRIFT')
        return content, False
    if content.count(NEXT) != 1 or not all(name in content[:content.index(NEXT)] for name in ('$c2allowed =', '$host', '$path', '$args', '$u')):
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
    print('Changes: the two official records of one CVE number for the CVSS Calculator')
    if o.command == 'write':
        if o.out.exists():
            print('STOP: %s exists already' % o.out)
            return 1
        o.out.write_bytes(new.encode('utf-8'))
        print('Written: %s' % o.out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
