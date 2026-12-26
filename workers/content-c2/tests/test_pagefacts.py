"""What the code itself writes on the page (pagefacts.py): the update, the rows without a fix, the conditions, the facts the writer hears first. Synthetic."""
import copy
import unittest

import group_fixtures as G
from c2worker.pagefacts import Facts, day
from c2worker.story_contract import Contract

GREF = Contract().gref


def facts(units=(), table=None, sources=(), cve='CVE-2026-12345'):
    """Facts of the synthetic group with these typed units of the vendor, this table of the server and these sources more."""
    inp = copy.deepcopy(G.EXAMPLE['input'])
    snap = inp['evidence_snapshot']
    snap['article_support']['step_support'] = [{'id': 'ST%d' % (i + 1), 'kind': k, 'text': t, 'source_id': snap['sources'][0]['id'], 'fragment_ids': [snap['sources'][0]['fragments'][0]['id']]} for i, (k, t) in enumerate(units)]
    if table is not None:
        snap['story_support']['facts']['affected_table'] = [dict(zip(('component', 'vulnerable', 'fixed'), r)) for r in table]
    snap['sources'] += sources
    f = Facts(inp, GREF)
    f.lead = cve
    return f


def kev(due='2026-12-28'):
    say = lambda name, text: {'id': 'K-' + name, 'kind': 'text', 'text': text, 'locator': '/vulnerabilities/0/cisa_original.%s#cp=0:%d' % (name, len(text))}      # noqa: E731
    return {'id': 'S9', 'role': 'cisa_kev', 'title': 'Known Exploited Vulnerabilities', 'publisher': 'CISA', 'published_at': '2026-12-07T00:00:00Z', 'content_truncated': False,
            'fragments': [say('cveID', 'CVE-2026-12345'), say('dueDate', due)]}


def advisory(text):
    return {'id': 'S8', 'role': 'vendor_advisory', 'title': 'Central', 'publisher': 'Vates', 'published_at': '2026-12-07T00:00:00Z', 'content_truncated': False,
            'fragments': [{'id': 'A1', 'kind': 'text', 'text': text, 'locator': '/a'}]}


class Update(unittest.TestCase):
    def test_one_release_and_one_for_every_branch(self):
        self.assertRegex(facts(table=[('Router', 'before 8.1', '8.1')]).update(), r'^Update .*Xen Orchestra to 8\.1 or later\.')
        self.assertRegex(facts(table=[('Router', '8.0 before 8.0.4', '8.0.4'), ('Router', '7.1 before 7.1.9', '7.1.9')]).update(), r'to the fixed release of your branch: 7\.1\.9 or 8\.0\.4\.')
        self.assertIn('Switch to 3.2; Router to 8.1', facts(table=[('Router', 'before 8.1', '8.1'), ('Switch', 'before 3.2', '3.2')]).update())

    def test_a_version_without_a_fix_is_named(self):
        f = facts([('unfixed', 'Router: affected 6.0 through 6.9.')], [('Router', '8.0 before 8.0.4', '8.0.4')])
        self.assertEqual(f.table(), [{'component': 'Router', 'vulnerable': '6.0 through 6.9', 'fixed': ''}])
        self.assertIn('The sources name no fixed release for', f.update())

    def test_a_release_only_the_advisory_names(self):
        def fixed(record, text):
            f = facts([('record', record)], [], [advisory(text)])
            return f.table()[0]['fixed'], f.update()
        release, update = fixed('Central: affected through 2026.3.', 'All instances not running 2026.3.1 are affected. The user guide is version 2026.3.9.')
        self.assertEqual((release, 'to 2026.3.1 or later.' in update, 'no fixed release' in update), ('2026.3.1', True, False))
        for record, text in (('Central: affected through 2026.3.', 'Upgrade from 2026.3 today.'), ('Central: affected through 2026.3.', 'Upgrade to 2027.1.4 today.'),
                             ('Central: affected through 2026.3.', 'We shipped 2026.3.1 in May.'), ('Central: affected 2025.4, 2026.3.', 'Upgrade to 2026.3.1 today.')):
            with self.subTest(text):
                self.assertEqual(fixed(record, text)[0], '')

    def test_no_fix_does_not_stand_beside_install_the_update(self):
        f = facts([('record', 'Central: affected through 2026.3.'), ('fix', 'Install the security update for Central.')], [])
        self.assertEqual((f.table()[0]['fixed'], f.shown_table()[0]['fixed']), ('', 'see the advisory of Vates'))
        self.assertIn('Vates has released updates', f.update())
        self.assertNotIn('no fixed release', f.update())
        f = facts([('record', 'Central: affected through 2026.3.')], [])      # and without an update the table says so
        self.assertEqual(f.shown_table()[0]['fixed'], '')

    def test_a_patch_the_vendor_wants_on_top(self):
        f = facts([('fix', 'Upgrade to release 10.3. Then customers must apply the patch 10.3.18 manually.')], [('Router', 'before 10.3', '10.3')])
        self.assertIn('says: “', f.update())
        self.assertIn('apply the patch 10.3.18 manually', f.update())

    def test_without_a_fix_the_reader_knows_whom_to_ask(self):
        f = facts(table=[])
        f.lines = {'ask': 'The official texts name no release with the fix. Ask Vates whether there is an update.'}
        self.assertEqual(f.update(), f.lines['ask'])

    def test_the_deadline_of_cisa(self):
        self.assertTrue(facts(table=[('Router', 'before 8.1', '8.1')], sources=[kev()]).update().endswith(' US federal agencies have to do this by 28 December 2026.'))
        self.assertNotIn('federal', facts(table=[('Router', 'before 8.1', '8.1')], sources=[kev()], cve='CVE-2026-12346').update())
        self.assertNotIn('federal', facts(table=[('Router', 'before 8.1', '8.1')], sources=[kev('soon')]).update())

    def test_what_the_vendor_adds_to_its_update(self):
        f = facts([('note', '*The fix came twice. Compare the build of the engine. It takes a minute.')], [('Router', 'before 8.1', '8.1')])
        self.assertTrue(f.update().endswith(' 8.1 or later. Vates adds: “The fix came twice. Compare the build of the engine.”'), f.update())


class Told(unittest.TestCase):
    def test_the_versions_are_the_table_of_the_editors(self):
        said = '\n'.join(facts(table=[('Router', 'through 26.2.3', ''), ('Switch', '3.0 before 3.2', '3.2')]).told())
        self.assertIn('The table on the page, made by the editors: Affected versions: Router through 26.2.3; Switch 3.0 before 3.2.', said)

    def test_who_does_not_have_to_worry_and_what_cisa_says(self):
        said = facts([('unaffected', 'Hosted customers do not need to do anything.')], sources=[kev()]).told()
        self.assertIn('Not affected or already protected: Hosted customers do not need to do anything.', said)
        self.assertEqual(said[0], 'For the last paragraph of the story: on 7 December 2026 CISA added CVE-2026-12345 to its catalog of Known Exploited Vulnerabilities (KEV).')

    def test_who_shows_the_versions(self):
        self.assertTrue(facts(table=[('Router', 'before 8.1', '8.1')]).shows_versions())
        self.assertTrue(facts([('affected', 'Router 8.0 and older')], []).shows_versions())      # below the table, in the words of the vendor
        self.assertFalse(facts(table=[]).shows_versions())

    def test_a_day(self):
        self.assertEqual((day('2026-12-07T10:00:00Z'), day('2026-02-28'), day(None), day('soon')), ('7 December 2026', '28 February 2026', '', ''))

    def test_an_investigation_has_none_of_it(self):
        f = Facts({'brief': {}, 'evidence_snapshot': {'sources': [{'publisher': {'name': 'Fernwood Labs'}, 'published_at': '2026-10-12T00:00:00Z'}]}}, GREF)
        self.assertEqual((f.no_advice(), f.shown_table(), f.shows_versions()), ('Fernwood Labs gives no advice in this report.', [], False))
        self.assertEqual(f.see_original(), 'We could not pick out clear advice from this report. See the original by Fernwood Labs, linked under Sources.')
        self.assertEqual((f.update(), f.table(), f.conditions(), f.told()), ('', [], [], ['The report is by Fernwood Labs and came out on 12 October 2026. When all this happened stands in SOURCE.']))


if __name__ == '__main__':
    unittest.main()
