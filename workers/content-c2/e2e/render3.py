"""Plain-text view of a document/3 in the owner's reference layout (for review only; the VPS renderer is separate).
[n] markers stay in the text; the source list resolves them; the context source is labelled as local owner notes."""


def _src_label(snap, sid):
    s = next(x for x in snap['sources'] if x['id'] == sid)
    if s['role'] == 'cyberdat_context':
        p = s['context_provenance']
        return 'CyberDat owner-approved context: %s (record %s, local reference)' % (p['key'], p['record_revision'])
    return '%s (%s) %s' % (s['publisher'], s['role'], s['url'] or '')


def text_view(doc, job):
    snap = job['input']['evidence_snapshot']
    kf = doc['key_facts']
    out = [doc['headline_hook'], '=' * min(len(doc['headline_hook']), 100), '', doc['dek'], '', 'In 30 seconds']
    out += ['- ' + t for t in doc['tldr']]
    out += ['', 'What happened'] + [p + '\n' for p in doc['what_happened']]
    if 'attack_steps' in doc:
        out.append('How the attack works')
        out += ['%d. %s. %s' % (i + 1, s['title'].rstrip('.'), s['text']) for i, s in enumerate(doc['attack_steps'])]
        out.append('')
    if 'affected_table' in doc:
        out.append('Affected and fixed versions')
        out.append('| Component | Vulnerable | Fixed |')
        out += ['| %s | %s | %s |' % (r['component'], r['vulnerable'], r['fixed']) for r in doc['affected_table']]
        out.append('')
    out.append('How to check')
    out += ['- ' + c['text'] for c in doc['how_to_check']]
    out += ['', 'What to do'] + ['[ ] ' + a['text'] for a in doc['what_to_do']]
    out += ['', 'What the sources do not say'] + ['- ' + u for u in doc['unknowns']]
    out += ['', 'Fact card',
            '  CVE: %s' % kf['cve'], '  Status: %s' % kf['status'], '  Product: %s' % kf['product'],
            '  Impact: %s' % (kf['impact'] if kf['impact'] is not None else 'not supplied by the frozen sources'),
            '  Fixed in: %s' % (', '.join(kf['fixed_in']) if kf['fixed_in'] else 'not supplied by the frozen sources'),
            '  CWE: %s' % (', '.join(kf['cwe']) if kf['cwe'] else 'not supplied by the frozen sources')]
    out += ['', 'About ' + kf['product'], doc['about_product']]
    out += ['', 'Cover (text only): %s | %s | template %s' % (doc['cover']['hook'], ' / '.join(doc['cover']['scene_lines']),
                                                            doc['cover']['template_hint'])]
    out += ['', 'Sources'] + ['[%d] %s' % (s['number'], _src_label(snap, s['source_id'])) for s in doc['sources']]
    return '\n'.join(out) + '\n'
