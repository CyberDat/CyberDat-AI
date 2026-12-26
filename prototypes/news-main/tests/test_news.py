"""The news probe without network and without a model. Every name here is invented."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import events  # noqa: E402
import radar  # noqa: E402
import sources  # noqa: E402
import write  # noqa: E402

NOTICE = ['On May 4, 2027, Harbor Lane Bank said that attackers copied a file with the names and account numbers of 41,200 customers in Porto.',
          'The bank noticed the copy on May 2, 2027 and switched the server off the same day.', 'It does not know who the attackers are. It will write to every customer whose data was in the file by May 20, 2027.',
          'Group: Tin Heron | What the group claims: 3 million records | Public confirmation: the group\'s claim only']
EVENT = {'id': 'bank', 'type': 'breach', 'sources': [{'id': 'S1', 'who': 'Harbor Lane Bank', 'kind': 'company', 'title': 'Notice to customers', 'date': '2027-05-04', 'url': 'https://harborlane.example/notice', 'text': NOTICE}]}


def story(answers):
    """A story whose model answers from a list: (stage, value) in order; every sentence is fine unless told otherwise."""
    asked = []

    def ask(stage, question, schema):
        asked.append((stage, question))
        if stage == 'check':
            rows = [x for x in question.split('\nSTORY\n')[1].split('\n\nReturn')[0].split('\n') if x]
            return {'sentences': [{'n': i + 1, 'from': [1], 'verdict': answers.get(x.split('. ', 1)[1], 'ok'), 'why': 'x'} for i, x in enumerate(rows)]}
        if stage == 'pair':
            n = schema['properties']['entries']['minItems']
            return {'entries': [{'n': i + 1, 'differs': '', 'weight': 'none', 'better': ''} for i in range(n)]}
        if stage == 'whole':
            return {'missing': []}
        return answers[stage].pop(0) if len(answers[stage]) > 1 else answers[stage][0]
    s = write.Story(json.loads(json.dumps(EVENT)), ask)
    return s, asked


class Radar(unittest.TestCase):
    def test_only_title_date_and_link_of_a_feed_are_kept(self):
        rows = radar.feed('<rss><channel><item><title>Bank &amp;amp; port hacked</title><link>https://n.example/a</link><description>SECRET TEXT</description><pubDate>Tue, 04 May 2027 10:00:00 +0200</pubDate></item>'
                          '<item><title>No date</title><pubDate>None</pubDate></item></channel></rss>')
        self.assertEqual(rows, [['2027-05-04T08:00', 'Bank & port hacked', 'https://n.example/a']])

    def test_a_sitemap_fills_the_days_the_feed_does_not_reach(self):
        more = radar.sitemap('<url><loc>https://n.example/bank-breach-porto</loc><lastmod>2027-05-01T08:00:00Z</lastmod></url><url><loc>https://n.example/a</loc><lastmod>2027-05-04T08:00:00Z</lastmod></url>')
        rows = radar.join([['2027-05-04T08:00', 'Bank hacked', 'https://n.example/a']], more, '2027-04-30')
        self.assertEqual([r[1] for r in rows], ['Bank hacked', 'bank breach porto'])


class Events(unittest.TestCase):
    def test_every_headline_is_in_exactly_one_group(self):
        self.assertEqual(events.whole([[0, 1], [1, 2], [9]], 5), [[0, 1], [2], [3], [4]])

    def test_corrections_by_hand(self):
        self.assertEqual(events.apply([[0, 1], [2], [3]], {'split': [1], 'join': [[2, 3]]}), [[0], [1], [2, 3]])

    def test_points_can_be_looked_up(self):
        p = events.points({'publishers': ['a', 'b', 'c'], 'people': 2_000_000, 'known': 1, 'now': True})
        self.assertEqual((p, sum(p.values())), ({'publishers': 4, 'people': 2, 'known': 1, 'now': 1}, 8))
        self.assertEqual(events.points({'publishers': ['a'] * 6, 'people': 0, 'known': 0, 'now': False})['publishers'], 6)


class Sources(unittest.TestCase):
    def test_a_table_keeps_claim_and_confirmation_apart(self):
        page = '<main><table><tr><th>Victim</th><th>What the group claims</th><th>Confirmed</th></tr><tr><td>Bank</td><td>3M rows</td><td>an incident only</td></tr></table><p>%s</p></main>' % ('word ' * 70)
        self.assertEqual(sources.paragraphs(page)[0], 'Victim: Bank | What the group claims: 3M rows | Confirmed: an incident only')

    def test_the_six_sites_are_never_a_source(self):
        for u in ('https://www.bleepingcomputer.com/news/x/', 'https://therecord.media/x', 'http://harborlane.example/'):
            self.assertFalse(sources.allowed(u))

    def test_a_site_that_wants_no_ai_input_is_not_read(self):
        old, sources.fetch = sources.fetch, lambda u: (200, b'User-agent: *\nContent-Signal: ai-train=no, ai-input=no, search=yes\nAllow: /\n', 'text/plain')
        try:
            self.assertFalse(sources.allowed('https://closed.example/a'))
            sources.fetch = lambda u: (200, b'User-agent: *\n\nDisallow: /private/\n', 'text/plain')
            self.assertTrue(sources.allowed('https://open.example/a'))
            self.assertFalse(sources.allowed('https://open.example/private/a'))
            sources.fetch = lambda u: (403, b'', 'text/plain')
            self.assertFalse(sources.allowed('https://refuses.example/a'))
        finally:
            sources.fetch = old

    def test_what_belongs_to_one_entry_stays_together(self):
        out = sources.cut(['Released May 4', 'Impact: one', 'Description: a', 'Found by: Ana', 'Impact: two', 'End here'], {'glue': '^Impact:', 'until': 'End here'})
        self.assertEqual(out, ['Released May 4', 'Impact: one Description: a Found by: Ana', 'Impact: two'])


class Writing(unittest.TestCase):
    def setUp(self):
        self.s, _asked = story({})

    def test_numbers_names_and_quotes_have_to_stand_in_the_sources(self):
        self.assertEqual(self.s.code('Harbor Lane Bank says attackers took data of 41,200 people.'), '')
        self.assertIn('number', self.s.code('Harbor Lane Bank says attackers took data of 42,000 people.'))
        self.assertIn('name', self.s.code('The attackers belong to Copper Kite.'))
        self.assertIn('nobody said', self.s.code('The bank said “we are deeply sorry” about it.'))

    def test_dates(self):
        self.assertEqual(self.s.code('The bank saw it on May 2, 2027.'), '')
        self.assertIn('date', self.s.code('The bank saw it on May 3, 2027.').replace('number', 'date'))

    def test_own_words(self):
        self.assertIn('copied', self.s.code('Attackers copied a file with the names and account numbers of customers.'))

    def test_nobody_is_charged_so_nothing_is_alleged(self):
        self.assertIn('nobody is charged', self.s.code('The attackers allegedly copied a file.'))

    def test_the_same_number_is_not_told_twice(self):
        again = 'In Porto 41,200 customers are hit.'
        self.assertEqual(self.s.twice({'paragraphs': ['Harbor Lane Bank lost the data of 41,200 people.', again]}), [again])

    def test_what_is_wrong_goes_and_below_300_words_there_is_no_story(self):
        fact = {'fact': NOTICE[0], 'by': 'Harbor Lane Bank', 'how': 'confirmed', 'part': 'news', 'from': [1]}
        good, bad = 'Harbor Lane Bank says attackers took the data of 41,200 people in Porto.', 'The group confirmed the theft of all records.'
        s, asked = story({'plan': [{'facts': [fact], 'lead': [1, 1]}], 'write': [{'headline': 'Attackers copy customer data of Harbor Lane Bank', 'paragraphs': [good + ' ' + bad]}], bad: 'too_sure'})
        out = s.write()
        self.assertEqual((out['paragraphs'], out['result']), ([good], 'FAIL'))
        self.assertTrue(any('Harbor Lane Bank: confirmed) ' in q for stage, q in asked if stage == 'write'))

    def test_the_prompt_is_short_and_has_its_places(self):
        self.assertLess(len(write.PROMPT.split()), 330)
        self.assertTrue(all(x in write.PROMPT for x in ('{low}', '{high}', '{facts}')))


if __name__ == '__main__':
    unittest.main()
