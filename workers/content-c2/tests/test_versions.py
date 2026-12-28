"""The table "Who is affected" (versions.py): what the model reads is held against the texts, the same way for every vendor. Synthetic."""
import unittest

from c2worker.versions import MANY, NOT_NAMED, Range, Table, fixes_differ, for_the_reader, releases, rows_of, same_branch, several_fixes, short

GATE = """Norvane Gate has a hole in its login page.
Affected Version(s):
Norvane Gate 6.0 through 6.3.3
Norvane Gate 5.1.0 through 5.1.9
Norvane Relay before 2.2
Fixed Version(s):
Norvane Gate 6.3.4
Norvane Gate 7.1
Norvane Relay 2.2
Fixed on master branch"""
LISTED = rows_of('Norvane Gate 6.0 through 6.3.3\nNorvane Gate 5.1.0 through 5.1.9\nNorvane Relay before 2.2')
FIXES = ['Norvane Gate 6.3.4\nNorvane Gate 7.1\nNorvane Relay 2.2\nFixed on master branch']
GOOD = [('Norvane Gate', '6.0 through 6.3.3', '6.3.4'), ('Norvane Gate', '5.1.0 through 5.1.9', ''), ('Norvane Relay', 'before 2.2', '2.2')]
SHOWN = [('Norvane Gate 6.x', *GOOD[0][1:]), ('Norvane Gate 5.1.x', *GOOD[1][1:]), GOOD[2]]      # the branch stands beside the component


def rows(*told):
    return [dict(zip(('component', 'vulnerable', 'fixed'), r)) for r in told]


def table(text=GATE, listed=LISTED, fixes=FIXES, known=(), product='Norvane Gate'):
    return Table([(True, text)], list(known), list(listed), list(fixes), product)


def cells(t):
    return [tuple(r.values()) for r in t.finish()]


class Words(unittest.TestCase):
    def test_versions_as_vendors_write_them(self):
        for text, found in (('before 7.24.2', ['7.24.2']), ('7.4 GA through update 92', ['7.4', '7.4 update 92']), ('2025.Q1.0 through 2025.Q1.4', ['2025.Q1.0', '2025.Q1.4']),
                            ('12.8.8 HF1', ['12.8.8 HF1']), ('CVE-2026-1234 in KB500123', []), ('the December 2026 security update', []), ('for x64-based systems', [])):
            with self.subTest(text):
                self.assertEqual([v for v, _a, _b in releases(text)], found)

    def test_a_range_knows_what_is_in_it(self):
        for cell, inside, outside in (('6.0 through 6.3.3', '6.3.3', '6.3.4'), ('before 2.2', '2.1.9', '2.2'), ('6.5.23.0 and earlier', '6.5.23.0', '6.5.24'),
                                      ('7.0.1, 7.0.4, 7.1', '7.0.4', '7.0.2'), ('2025.Q1.0 through 2025.Q1.4', '2025.Q1.4', '2025.Q1.5')):
            with self.subTest(cell):
                self.assertEqual((Range(cell).holds(inside), Range(cell).holds(outside)), (True, False))

    def test_branches(self):
        self.assertTrue(same_branch('17.1.2', '17.1.3.2') and same_branch('2025.Q1.4', '2025.Q1.5'))
        self.assertFalse(same_branch('2025.Q1.4', '2025.Q2.0') or same_branch('6.3.3', '7.1'))

    def test_a_cell_a_reader_can_read(self):
        self.assertEqual(short('KERNEL 702, KERNEL 731, KERNEL 740'), 'KERNEL 702, 731, 740')
        sheet = ', '.join('9.%d.%d' % (i % 3, i) for i in range(MANY + 6))
        self.assertEqual(short(sheet), '%d releases of 9.0, 9.1, 9.2, listed in the CVE record' % (MANY + 6))


class Shown(unittest.TestCase):
    """One row is one branch with one fix, and the branch stands beside the component."""

    def test_the_fixes_of_several_branches_in_one_cell(self):
        for row, known, want in (
                (('Gate', 'v2.9.3+6eba5be', '2.11.3, 2.10.12, 2.9.17'), (), [('Gate 2.11.x', 'before 2.11.3', '2.11.3'), ('Gate 2.10.x', 'before 2.10.12', '2.10.12'), ('Gate 2.9.x', 'before 2.9.17', '2.9.17')]),
                (('Gate', '>= 5.0, < 5.2.1, >= 6.0, < 6.1.4', '5.2.1, 6.1.4'), (), [('Gate 5.x', '< 5.2.1', '5.2.1'), ('Gate 6.x', '< 6.1.4', '6.1.4')]),
                (('Gate', 'all', '5.2.1 and 6.1.4'), (('Gate', '5.0 before 5.2.1', ''), ('Gate', '6.0 through 6.1.3', '')), [('Gate 5.x', '5.0 before 5.2.1', '5.2.1'), ('Gate 6.x', '6.0 through 6.1.3', '6.1.4')])):
            with self.subTest(row):
                self.assertEqual([tuple(r.values()) for r in for_the_reader(rows(row), rows(*known))], want)
        self.assertEqual((several_fixes('5.2.1'), several_fixes('5.2.1, 5.2.1.4'), several_fixes('see the advisory')), ([], [], []))

    def test_a_good_row_stays_as_it_is(self):
        for row in (('Gate', 'before 6.3.4', '6.3.4'), ('Gate 4.4', '4.4.0 through 4.4.8', '4.4.9'), ('Gate', '12.8.8 HF1 and all previous versions', '2026.1'),
                    ('Gate', 'KERNEL 702, 731, 740', ''), ('Office LTSC 2021', 'affected', 'see the advisory')):
            with self.subTest(row):
                self.assertEqual([tuple(r.values()) for r in for_the_reader(rows(row))], [row])

    def test_the_branch(self):
        for told, want in (((('Gate', '11.0.0-M1 through 11.0.0-M11', '11.0.0-M12'), ('Gate', '8.5.0 through 8.5.93', '8.5.94')), ['Gate 11.0.x', 'Gate 8.5.x']),
                           ((('Gate', '7.4 before update 19', '7.4 update 19'), ('Gate', '7.3 before update 4', '7.3 update 4')), ['Gate 7.4', 'Gate 7.3']),
                           ((('Gate', '2024.Q4.0 through 2024.Q4.5', '2024.Q4.6'), ('Gate', '2024.Q3', '')), ['Gate 2024.Q4.x', 'Gate 2024.Q3']),
                           ((('Gate', '13.0.1 through 14.1.2', ''), ('Gate', '15.0.0 through 15.0.4', '')), ['Gate', 'Gate 15.0.x']),
                           ((('Gate 10 LTS', 'before 10.2.1', '10.2.1'), ('Gate 11', 'before 11.0.3', '11.0.3')), ['Gate 10 LTS', 'Gate 11']),
                           ((('Gate', 'before 10.4.18+security-01', '10.4.18+security-01'), ('Gate', 'before 11.2.9+security-01', '11.2.9+security-01'), ('Gate', 'before 11.3.6+security-01', '11.3.6+security-01')),
                            ['Gate 10.4.x', 'Gate 11.2.x', 'Gate 11.3.x'])):
            with self.subTest(told):
                self.assertEqual([r['component'] for r in for_the_reader(rows(*told))], want)

    def test_no_name_in_a_version_cell(self):
        told = rows(('Norvane DXP', '2024.Q4.0 through DXP 2024.Q4.5', 'DXP 2024.Q4.6'), ('KERNEL Gate', 'KERNEL 702', ''), ('Gate Update', '7.4 before update 19', ''))
        self.assertEqual([(r['vulnerable'], r['fixed']) for r in for_the_reader(told)], [('2024.Q4.0 through 2024.Q4.5', '2024.Q4.6'), ('702', ''), ('7.4 before update 19', '')])

    def test_the_editor_hears_where_before_is_ours(self):
        for text, ours in (('We fixed the hole in Norvane Gate 6.3.4.', 1), ('Norvane Gate before 6.3.4 has a hole. We fixed it in Norvane Gate 6.3.4.', 0)):
            with self.subTest(text):
                t = table(text, [], ['We fixed the hole in Norvane Gate 6.3.4.'])
                t.by_code()
                t.finish()
                self.assertEqual(len(t.unsaid), ours)


class Rows(unittest.TestCase):
    def test_good_rows_pass(self):
        t = table()
        self.assertEqual((t.take(rows(*GOOD)), cells(t), t.notes), ('', SHOWN, []))

    def test_a_fixed_release_without_a_row(self):
        t = table()
        t.take(rows(*GOOD))
        t.finish()
        self.assertEqual(t.more, ['Norvane Gate 7.1'])    # and the master branch is no version

    def test_what_does_not_pass(self):
        for change, why in ((('Norvane Gate', '6.0 through 6.9', '6.3.4'), 'not in the texts'), (('Norvane Gate', 'before 6.3.3', '6.3.4'), 'not in the texts'),
                            (('Norvane Mail', '6.0 through 6.3.3', '6.3.4'), 'not in the texts')):
            with self.subTest(change):
                self.assertIn(why, table().take(rows(change, *GOOD[1:])))
        self.assertEqual(table().take(rows(*GOOD[:2])), 'not the affected versions the texts list')      # a branch is missing
        self.assertEqual(table().take(rows(*GOOD, ('Norvane Gate', '6.0 through 6.3.3', ''))), 'one branch stands there twice')
        self.assertEqual(table().take([]), 'no rows')

    def test_a_fix_that_does_not_belong_there_leaves_an_empty_cell_and_a_note(self):
        for at, fixed, why in ((1, '7.1', 'another branch'), (1, '6.3.4', 'another branch'), (0, '6.3.3', 'do not call it fixed'), (0, '9.9', 'no version of the texts'), (1, '2.2', 'another component')):
            with self.subTest(fixed):
                told = [list(x) for x in GOOD]
                told[at][2] = fixed
                t = table()
                self.assertEqual(t.take(rows(*told)), '')
                self.assertEqual((t.rows[at]['fixed'], len(t.notes)), ('', 1))
                self.assertIn(why, t.notes[0])

    def test_a_fix_inside_an_affected_range(self):
        t = table('Affected: Gate 6.0 through 6.3.3, Gate 6.1 through 6.4. Fixed in Gate 6.3.', [], ['Fixed in Gate 6.3.'], product='Gate')
        t.take(rows(('Gate', '6.0 through 6.3.3', '6.3')))
        self.assertEqual((t.rows[0]['fixed'], 'affected as well' in t.notes[0]), ('', True))


class ByCode(unittest.TestCase):
    """What stands on the page when the model gave nothing that passes."""

    def test_the_lists_of_the_vendor(self):
        t = table()
        t.by_code()
        self.assertEqual(cells(t), SHOWN)

    def test_two_branches_in_one_line_are_two_rows(self):
        listed = rows(('Gate', '7.3.3-7015 and older versions, 8.2.2-8015 and older versions', ''))
        t = table('Gate: affected 7.3.3-7015 and older versions, 8.2.2-8015 and older versions.', listed, [], listed, 'Gate')
        two = [('Gate', '7.3.3-7015 and older versions', ''), ('Gate', '8.2.2-8015 and older versions', '')]
        self.assertEqual(t.take(rows(*two)), '')
        t = table('Gate: affected 7.3.3-7015 and older versions, 8.2.2-8015 and older versions.', listed, [], listed, 'Gate')
        t.by_code()
        self.assertEqual(cells(t), [('Gate %d.x' % n, *r[1:]) for n, r in zip((7, 8), two)])
        self.assertTrue(Range(listed[0]['vulnerable']).holds('7.3.1') and not Range(listed[0]['vulnerable']).holds('8.2.3'))

    def test_the_sentences_of_a_bulletin_without_a_list(self):
        t = table('Versions 6.5.23.0 and earlier of Norvane Gate are affected by this hole.', [], [])
        t.by_code()
        self.assertEqual(cells(t), [('Norvane Gate', '6.5.23.0 and earlier', '')])

    def test_only_the_release_with_the_fix_is_known(self):
        t = table('We fixed the hole in Norvane Gate 6.3.4.', [], ['We fixed the hole in Norvane Gate 6.3.4.'])
        t.by_code()
        self.assertEqual(cells(t), [('Norvane Gate', 'before 6.3.4', '6.3.4')])

    def test_two_fixed_releases_do_not_call_each_other_affected(self):
        said = 'We fixed the hole in Norvane Gate 7.24.2, 7.23.4 and 6.49.21.'
        t = table(said, [], [said])
        t.by_code()
        self.assertEqual(cells(t), [('Norvane Gate %s.x' % v.rsplit('.', 1)[0], 'before ' + v, v) for v in ('7.24.2', '7.23.4', '6.49.21')])

    def test_no_version_at_all(self):
        t = table('Norvane Gate has a hole.', [], [])
        t.by_code()
        self.assertEqual(cells(t), [('Norvane Gate', NOT_NAMED, '')])

    def test_single_releases_without_a_fix_are_one_row(self):
        listed = rows(*[('KERNEL', '7.%d' % i, '') for i in range(5)])
        t = table('\n'.join('KERNEL 7.%d is affected' % i for i in range(5)), listed, [])
        t.by_code()
        self.assertEqual(cells(t), [('KERNEL', '7.0, 7.1, 7.2, 7.3, 7.4', '')])


class TwoTexts(unittest.TestCase):
    """Which release closes the hole: two texts on one flaw are compared by code."""

    def test_another_fix_for_the_same_branch(self):
        here, there = fixes_differ(['Upgrade Gate 4.4.0 through 4.4.8 to 4.4.9 or above.', 'Gate 4.4 is fixed in 4.4.12.'])
        self.assertEqual(('4.4.9' in here, '4.4.12' in there), (True, True))
        for other in ('Release 4.4.9 is still affected, only 4.4.12 closes the hole.', 'We found that 4.4.9 remains vulnerable.', 'Affected: Gate 4.4.0 before 4.4.12.'):
            with self.subTest(other):
                self.assertIsNotNone(fixes_differ(['The flaw is fixed in 4.4.9.', other]))

    def test_the_same_told_in_another_way_is_no_difference(self):
        for one, other in (('Upgrade to 4.4.9 or above.', 'Gate from 4.4.0 before 4.4.9 is affected.'),
                           ('The flaw is fixed in 4.4.9 and 5.0.6.', 'The flaw is fixed in 5.0.6.'),
                           ('The flaw is fixed in 4.4.9.', 'The flaw is fixed in 5.0.6.'),
                           ('The flaw is fixed in 4.4.9.', 'Gate 4.4.0 through 4.4.8 is affected.'),
                           ('The flaw is fixed in 4.4.9.', 'Nobody names a release.')):
            with self.subTest(other):
                self.assertIsNone(fixes_differ([one, other]))


if __name__ == '__main__':
    unittest.main()
