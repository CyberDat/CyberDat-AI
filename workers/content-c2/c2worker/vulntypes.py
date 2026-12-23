"""Vulnerability types by CWE (owner review of #236, 22.12): a group story (protocol 2.5) told every CVE of a bulletin
as command injection although the CWEs were 426, 89, 78, 798 and 1188.

- cve_cwes(snapshot): {cve: {cwe}} from the frozen evidence - a source whose cve_metadata (or title) names exactly one
  CVE gives that CVE the CWE ids of its cve_metadata fragments (NVD and CISA KEV records are per CVE).
- phrases(text): the vulnerability type phrases a text uses, each with the CWE ids it may describe.
- A phrase fits a CVE when its CWE set meets the CVE's CWEs. Types outside this table are not judged.
Nothing here is a contract rule; the worker's local check uses it on top of the contract."""
import re

CVE_ID = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
CWE_ID = re.compile(r'\bCWE-(\d{1,5})\b', re.I)

# (label, phrase regex, CWE ids the phrase may describe). The label is what the prompt tells the model.
TYPES = [
    ('OS command injection', r'(?:os |operating system |shell )?command injection|shell injection', {'77', '78'}),
    ('SQL injection', r'sql injection|sqli\b', {'89'}),
    ('code injection', r'code injection', {'94', '95'}),
    ('cross-site scripting', r'cross[- ]site scripting|\bxss\b', {'79', '80'}),
    ('cross-site request forgery', r'cross[- ]site request forgery|\bcsrf\b', {'352'}),
    ('server-side request forgery', r'server[- ]side request forgery|\bssrf\b', {'918'}),
    ('path traversal', r'(?:path|directory) traversal', {'22', '23', '24', '35', '36'}),
    ('untrusted search path', r'(?:untrusted |uncontrolled )?search[- ]path', {'426', '427'}),
    ('hard-coded credentials', r'hard[- ]?coded (?:credentials?|passwords?|keys?|secrets?)', {'798', '259', '321'}),
    ('insecure default', r'insecure default(?:s| configuration| settings?)?|insecure (?:[\w-]+ ){0,2}configuration',
     {'1188', '276', '453', '16'}),
    ('insecure deserialization', r'(?:insecure |unsafe |untrusted )?deserialization', {'502'}),
    ('XML external entity', r'xml external entit(?:y|ies)|\bxxe\b', {'611'}),
    ('unrestricted file upload', r'(?:unrestricted |arbitrary |malicious )file upload', {'434'}),
    ('use-after-free', r'use[- ]after[- ]free', {'416'}),
    ('buffer overflow', r'(?:buffer|heap|stack) overflow|out[- ]of[- ]bounds (?:write|read)', {'119', '120', '121', '122', '125', '787'}),
    ('authentication bypass', r'authentication bypass|(?:missing|improper|broken) authentication', {'287', '288', '290', '303', '304', '306', '1390'}),
    ('missing authorization', r'(?:missing|incorrect|improper) authorization|authorization bypass', {'862', '863', '285', '639'}),
]
_COMPILED = [(label, re.compile(r'(?<![\w-])(?:%s)(?![\w-])' % rx, re.I), cwes) for label, rx, cwes in TYPES]


def label(cwes):
    """The type label for a CVE's CWE ids, or None when the table does not know them (or they disagree)."""
    got = {lb for lb, _rx, ids in _COMPILED if ids & set(cwes)}
    return next(iter(got)) if len(got) == 1 else None


def phrases(text):
    """[(label, phrase, cwe ids)] of the type phrases in a text, in order of appearance."""
    out = []
    for lb, rx, ids in _COMPILED:
        for m in rx.finditer(text or ''):
            out.append((m.start(), lb, m.group(0), ids))
    return [(lb, ph, ids) for _s, lb, ph, ids in sorted(out, key=lambda x: x[0])]


def fits(ids, cwes):
    return bool(set(ids) & set(cwes))


def cve_cwes(snapshot):
    """{CVE id (upper): {CWE number}} from per-CVE sources of the evidence snapshot."""
    out = {}
    for s in snapshot.get('sources') or []:
        meta = [f['text'] for f in s.get('fragments') or [] if f.get('kind') == 'cve_metadata']
        cves = {x.upper() for t in meta for x in CVE_ID.findall(t)}
        if not cves:
            cves = {x.upper() for x in CVE_ID.findall(s.get('title') or '')}
        cwes = {m for t in meta for m in CWE_ID.findall(t)}
        if len(cves) == 1 and cwes:
            out.setdefault(next(iter(cves)), set()).update(cwes)
    return out


def stated_cves(text):
    return {x.upper() for x in CVE_ID.findall(text or '')}
