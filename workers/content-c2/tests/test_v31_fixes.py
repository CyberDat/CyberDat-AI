"""v3.1 small fixes: screen rotation in the montage, the card's Related CVE line, the product name in the body."""
import re
import unittest
from types import SimpleNamespace

from PIL import ImageDraw

from test_illustrations import green_scene

from c2worker import article, montage, prompts3

ALLOWED_IP = re.compile(r'^(198\.51\.100|203\.0\.113)\.\d{1,3}$')
ANY_IP = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}\b')


def screen_text(kind):
    _bg, lines = kind()
    return '\n'.join(''.join(t for t, _c in line) for line in lines)


class ScreenSet(unittest.TestCase):
    def test_six_cyber_screens(self):
        names = [k.__name__ for k in montage.KINDS['cyber']]
        self.assertEqual(names, ['_cyber_nmap', '_cyber_wireshark', '_cyber_msfconsole', '_cyber_kali', '_cyber_nginx',
                                 '_cyber_htop'])

    def test_only_documentation_addresses_no_exploit_no_cve(self):
        for style in montage.KINDS:
            for kind in montage.KINDS[style]:
                text = screen_text(kind)
                for ip in ANY_IP.findall(text):
                    self.assertRegex(ip, ALLOWED_IP, kind.__name__)
                low = text.lower()
                for bad in ('cve-', 'exploit', 'payload', 'rhost', 'lhost', 'meterpreter', 'use ', 'set '):
                    self.assertNotIn(bad, low, (kind.__name__, bad))
                for host in re.findall(r'\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|ru)\b', low):
                    self.assertIn(host, ('example.com', 'example.org'), kind.__name__)

    def test_screens_render(self):
        for kind in montage.KINDS['cyber']:
            self.assertEqual(montage.render_screen(kind, (640, 360)).size, (640, 360))


class Deck(unittest.TestCase):
    def test_no_repeat_until_the_set_is_used_then_cycles(self):
        d = montage.ScreenDeck('cyber', 12345)
        first = [d.next() for _ in range(6)]
        self.assertEqual(len(set(first)), 6)
        self.assertEqual([d.next() for _ in range(6)], first)

    def test_deterministic_and_seed_dependent(self):
        a = [montage.ScreenDeck('cyber', 7).next() for _ in range(1)]
        self.assertEqual(a, [montage.ScreenDeck('cyber', 7).next()])
        orders = {tuple(k.__name__ for k in montage.ScreenDeck('cyber', s).kinds) for s in range(20)}
        self.assertGreater(len(orders), 5)
        mains = {montage.ScreenDeck('cyber', s).kinds[0].__name__ for s in range(40)}
        self.assertGreater(len(mains), 1)                     # the main screen is no longer always nmap

    def test_one_article_three_pictures_six_distinct_screens(self):
        deck = montage.ScreenDeck('cyber', 99)
        seen = []
        for i in range(3):
            _out, report = montage.composite(green_scene(seed=i), 'cyber', i, deck)
            seen += [r['inserted'] for r in report if 'inserted' in r]
        self.assertEqual(len(seen), 6)
        self.assertEqual(len(set(seen)), 6)
        again = montage.ScreenDeck('cyber', 99)
        self.assertEqual(seen, [again.next().__name__.lstrip('_') for _ in range(6)])


class RelatedCve(unittest.TestCase):
    def test_card_never_shows_the_primary_cve(self):
        doc = {'related_cve': ['CVE-2026-0001']}
        self.assertEqual(article.card_related_cves(doc, 'CVE-2026-0001'), [])
        self.assertEqual(article.card_related_cves({'related_cve': []}, 'CVE-2026-0001'), [])
        self.assertEqual(article.card_related_cves({}, None), [])

    def test_other_cves_are_kept(self):
        doc = {'related_cve': ['CVE-2026-0001', 'CVE-2026-0002 is related [1].']}
        self.assertEqual(article.card_related_cves(doc, 'cve-2026-0001'), ['CVE-2026-0002 is related [1].'])

    def test_demo_card_hides_the_line(self):
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'e2e'))
        import run_bench4
        kf = {'cve': 'CVE-2026-0001', 'status': 's', 'product': 'Drupal core', 'impact': None, 'fixed_in': [], 'cwe': []}
        doc = {'headline_hook': 'h', 'dek': 'd', 'tldr': [], 'why_it_matters': [], 'what_happened': [],
               'how_to_check': [], 'what_to_do': [], 'unknowns': [], 'key_facts': kf, 'about_product': 'a',
               'sources': [], 'related_cve': ['CVE-2026-0001']}
        job = {'input': {'evidence_snapshot': {'topic': {'primary_cve': 'CVE-2026-0001'}, 'sources': []}}}
        text = run_bench4.text_view(doc, job)
        self.assertNotIn('Related CVE', text)
        doc['related_cve'] = ['CVE-2026-0001', 'CVE-2026-0002']
        self.assertIn('  Related CVE: CVE-2026-0002\n', run_bench4.text_view(doc, job))


def name_plan(display='Drupal core', notes_only=False):
    src = {'id': 's1', 'role': 'cyberdat_context' if notes_only else 'vendor_advisory', 'fragments': [{'id': 'f0'}]}
    ledger = [{'kind': 'name', 'aliases': [display],
               'locations': [{'source_id': 's1', 'pointer': '/sources/0/fragments/0/text'}]}]
    return SimpleNamespace(display_name=display, topic={'product': display}, snap={'fact_ledger': ledger},
                           by_id={'s1': src}, fmap={'f0': 'about'})


class ProductName(unittest.TestCase):
    def test_body_name_and_rule(self):
        p = name_plan()
        self.assertEqual(prompts3.body_name(p), 'Drupal core')
        self.assertIn('call it Drupal core, the exact name', prompts3.product_rule(p))
        self.assertIsNone(prompts3.body_name(name_plan(notes_only=True)))

    def test_rule_6_no_longer_suggests_the_software(self):
        self.assertGreaterEqual(prompts3.TEXT_REVISION, 9)
        import inspect
        src = inspect.getsource(prompts3)
        rule6 = next(line for line in src.splitlines() if "'6. Never use the words" in line)
        self.assertNotIn('the software', rule6)
        self.assertNotIn('the software', ' '.join(prompts3.ROLE_TEXT.values()))

    def test_findings_for_generic_wording(self):
        p = name_plan()
        doc = {'why_it_matters': ['A flaw in the software can expose sites.'],
               'what_happened': ['Drupal core fixed a flaw [1].']}
        f = dict(article.product_name_findings(p, doc))
        self.assertIn('/why_it_matters/0', f)
        self.assertNotIn('/what_happened/0', f)
        doc['why_it_matters'] = ['A flaw in Drupal core can expose sites.']
        self.assertEqual(article.product_name_findings(p, doc), [])
        self.assertEqual(article.product_name_findings(name_plan(notes_only=True), doc), [])


if __name__ == '__main__':
    unittest.main()
