"""The per-CVE facts a 2.5 VPS adds to the brief for a worker that asked for them (contract 0f575e1,
c2-group-cve-facts/1): brief.per_cve_facts (cwe, cvss, affected / fixed versions, kev, one record per covered CVE) and
brief.group_headline_facts (product, version_scope). They are read from the frozen official fragments on the VPS, which
recomputes them on submission.

A value that is there is used as it is; null means the VPS found no such fact, and the worker falls back to its own
reading of the evidence for that value only. Nothing is guessed from a null. A job without the two fields (a VPS that
does not serve them) works as before."""
import re

from .validate import Invalid
from . import vulntypes

# an open lower end: "10.3 (10.3.0.18) and earlier", "before 9.4.0.033", "through 6.2", "<= 6.2"
OPEN_BELOW = re.compile(r'\b(?:and|or)\s+(?:all\s+)?(?:earlier|older|prior|below|lower|previous)\b|\bbefore\b|\bprior to\b|'
                        r'\bearlier than\b|\bolder than\b|\blower than\b|\bup to\b|\bthrough\b|<|\u2264', re.I)


def check(inp):
    """The two fields as a set: one record per covered CVE in the same order, the count and product of the group.
    Invalid('TARGET_MISMATCH') otherwise (the schema already checked each record)."""
    b = inp['brief']
    rows, head = b.get('per_cve_facts'), b.get('group_headline_facts')
    if rows is None and head is None:
        return
    if rows is None or head is None or [r['cve_id'] for r in rows] != list(b.get('covered_cves') or []) \
            or head['cve_count'] != len(rows) or head['products'] != [b['target']['product']]:
        raise Invalid('TARGET_MISMATCH')


class CveFacts:
    def __init__(self, inp):
        b = inp['brief']
        self.rows = {r['cve_id'].upper(): r for r in b.get('per_cve_facts') or []}
        head = b.get('group_headline_facts') or {}
        self.version_scope = head.get('version_scope')

    def cwes(self, cve):
        """{CWE number} or None (not known to the VPS)."""
        got = (self.rows.get(cve.upper()) or {}).get('cwe')
        return {x.split('-', 1)[1] for x in got} if got else None

    def cvss(self, cve):
        """The NVD base score as the VPS writes it ("9.2") or None."""
        return ((self.rows.get(cve.upper()) or {}).get('cvss') or {}).get('score')

    def listed(self):
        """CVEs with an official KEV entry and date."""
        return {c for c, r in self.rows.items() if r['kev']['listed'] is True}

    def one_fix(self):
        """The fixed version every covered CVE has in common, or None (missing for one, or not the same)."""
        got = {r['fixed_version'] for r in self.rows.values()}
        return got.pop() if len(got) == 1 else None

    def headline_lead(self):
        """How a headline states group_headline_facts.version_scope in words: the contract refuses every version
        number in prose (VERSION_IN_PROSE), so the literal cannot be written. "Older" when the scope is open below
        ("... and earlier"), else "Affected" (a branch like "9.4.x": nothing says the affected ones are old). None
        without a scope."""
        if not self.version_scope:
            return None
        return 'Older' if OPEN_BELOW.search(self.version_scope) else 'Affected'


def cve_cwes(snapshot, facts):
    """vulntypes.cve_cwes of the evidence, with the VPS record of a CVE in place of the reading where there is one."""
    out = vulntypes.cve_cwes(snapshot)
    for cve in facts.rows:
        got = facts.cwes(cve)
        if got:
            out[cve] = got
    return out
