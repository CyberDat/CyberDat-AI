"""How the attack works, as the page shows it (owner 26.12): three or four cards, or the paragraph with one red line, or the paragraph alone.

The answers of the model are fixed; every text is synthetic. What a card says stands in the facts, and "could" stays "could"."""
import copy
import unittest

import test_investigation as I
import test_useful_story as T
from c2worker import cards, usefulstory

REACH = {'title': 'Attacker reaches the program', 'text': 'A remote attacker without an account reaches the program over the network.', 'close': 'An unauthenticated remote attacker reaches the program.'}
WRONG = {'title': 'Program rebuilds untrusted data', 'text': 'The program turns untrusted data back into live objects.', 'close': 'Adobe QuillStore contains a deserialization of untrusted data.'}
GAIN = {'title': 'Attacker could change settings', 'text': 'The attacker could open the store of another user and change settings.', 'close': 'This could allow an attacker to open the store of another user.'}
RESULT = ['The attacker could open the store of another user.', 'An attacker could open the store of another user and change settings.']
FLAW = ['Adobe QuillStore turns untrusted data back into live objects.', 'Adobe QuillStore contains a deserialization of untrusted data vulnerability.']


def answer(*steps, result=RESULT, flaw=FLAW):
    return {'steps': [dict(x) for x in steps], 'result': list(result), 'flaw': list(flaw)}


def page(value):
    doc, prov, diag = T.run(fake=T.Fake(cards=value))
    return doc, prov, diag


class Cards(unittest.TestCase):
    def test_three_steps_are_three_cards_and_the_last_one_is_the_gain(self):
        doc, prov, diag = page(answer(REACH, WRONG, GAIN))
        self.assertEqual(diag['page'], 'cards', diag.get('cards_dropped'))
        titled = [x for x in doc['how_attack_works'] if 'title' in x]
        self.assertEqual([x['title'] for x in titled], [REACH['title'], WRONG['title'], GAIN['title']])
        self.assertEqual(titled, doc['how_attack_works'][:3])
        self.assertNotIn('attack_result', doc)
        self.assertEqual(doc['flaw_line'], FLAW[0])
        self.assertEqual([c.get('scope') for c in prov['calls']][-1], '/how_attack_works')

    def test_two_steps_are_the_paragraph_with_one_red_line(self):
        doc, _prov, diag = page(answer(REACH, GAIN))
        self.assertEqual(diag['page'], 'result')
        self.assertEqual([x['kind'] for x in doc['how_attack_works']], ['explainer'])
        self.assertNotIn('title', doc['how_attack_works'][0])
        self.assertEqual(doc['attack_result'], RESULT[0])

    def test_the_red_line_is_not_told_twice(self):
        story = {'how_attack_works': 'Programs often turn stored data back into live objects. The trouble starts when a program rebuilds whatever comes in. ' + RESULT[0]}
        doc, _prov, diag = T.run(fake=T.Fake(story, cards=answer(REACH, GAIN)))
        self.assertEqual(diag['page'], 'result')
        self.assertEqual(str([doc['how_attack_works'], doc['attack_result']]).count(RESULT[0]), 1)

    def test_no_gain_in_the_facts_is_the_paragraph_alone(self):
        doc, _prov, diag = page(answer(result=(), flaw=()))
        self.assertEqual(diag['page'], 'text')
        self.assertFalse({'attack_result', 'flaw_line'} & set(doc))

    def test_one_thing_in_two_cards_is_one_step(self):
        twin = dict(REACH, title='Attacker connects', text='An attacker without an account reaches the program over the network from far away.')
        self.assertEqual(page(answer(REACH, twin, GAIN))[2]['page'], 'result')

    def test_an_invented_step_is_no_card(self):
        made = {'title': 'Attacker steals passwords', 'text': 'The attacker buys stolen passwords from criminals on a forum.', 'close': 'The attacker buys passwords.'}
        doc, _prov, diag = page(answer(REACH, made, GAIN))
        self.assertEqual(diag['page'], 'result')
        self.assertNotIn('forum', str(doc))

    def test_could_is_not_lost(self):
        sure = dict(GAIN, title='Attacker changes settings', text='The attacker opens the store of another user and changes settings.', close='The attacker opens the store of another user.')
        doc, _prov, diag = page(answer(REACH, WRONG, sure, result=['The attacker opens the store of another user.']))
        shown = ' '.join([x.get('title', '') + ' ' + x['text'] for x in doc['how_attack_works'][-1:]] + [doc.get('attack_result', '')])
        self.assertRegex(shown, r'\bcould\b', diag)
        self.assertNotIn('Attacker changes settings', str(doc))

    def test_a_title_is_as_careful_as_its_card(self):
        j = T.job()
        plan = T.plan(j)
        self.assertEqual(cards.careful(plan, 'Attacker changes settings', GAIN['text']), 'Attacker could change settings')
        code = plan.c.gref.card_title('Attacker changes settings', GAIN['text'], plan.snap)
        self.assertEqual(code, 'HEDGE_DROPPED')

    def test_a_failed_call_costs_no_article(self):
        class Broken(T.Fake):
            def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
                if 'steps' in schema['properties']:
                    from c2worker.ollama import CallFailed
                    raise CallFailed('timeout', 5)
                return super().chat(model, messages, parameters, schema, timeout_s, cancel)
        doc, prov, _diag = T.run(fake=Broken())
        self.assertIsNotNone(doc)
        self.assertEqual(prov['calls'][-1]['outcome'], 'timeout')
        self.assertFalse({'attack_result', 'flaw_line'} & set(doc))

    def test_the_story_itself_stays_word_for_word(self):
        before, after = page(answer(result=(), flaw=()))[0], page(answer(REACH, WRONG, GAIN))[0]
        for part in ('hook', 'cover_line', 'what_it_is', 'what_happened', 'what_this_means', 'what_to_do', 'unknowns', 'attributions'):
            self.assertEqual(before[part], after[part], part)

    def test_the_main_prompt_does_not_ask_for_cards(self):
        self.assertNotIn('steps', usefulstory.PROMPT)

    def test_the_contract_wants_the_cards_first_and_three_or_four(self):
        doc, _prov, _diag = page(answer(REACH, WRONG, GAIN))
        j = T.job()
        T.C.use(j['input']['evidence_snapshot'])
        for change in (lambda d: d['how_attack_works'].pop(), lambda d: d.update(attack_result=RESULT[0]), lambda d: d['how_attack_works'].insert(0, {'kind': 'explainer', 'text': WRONG['text']})):
            bad = copy.deepcopy(doc)
            change(bad)
            self.assertEqual(T.C.gref.card_rules(bad, j['input']['evidence_snapshot']), 'INVALID_SCHEMA')


class Investigation(unittest.TestCase):
    def sentences(self):
        doc, _prov, _diag = I.run()
        return doc, [s for p in doc['how_attack_works'] for s in I.R.sentences(I.R.bare(p['text']))]

    def go(self, value):
        fake = I.Fake()
        fake.cards = value
        doc, prov, diag = I.run(fake)
        self.assertIsNotNone(doc, diag)
        return doc, prov, diag

    def test_the_cards_hold_the_same_sentences(self):
        plain, sents = self.sentences()
        titles = [' '.join(I.R.words(s)[:4]) for s in (sents[0], sents[1], sents[2])]
        doc, prov, diag = self.go({'cards': [{'title': titles[0], 'first': 1, 'last': 1}, {'title': titles[1], 'first': 2, 'last': 2}, {'title': titles[2], 'first': 3, 'last': 3}], 'result': 0})
        self.assertEqual(diag['page'], 'cards', diag.get('page_refused'))
        self.assertEqual([s for p in doc['how_attack_works'] for s in I.R.sentences(I.R.bare(p['text']))], sents)
        self.assertEqual(I.R.story_words(doc), I.R.story_words(plain))
        self.assertEqual(prov['calls'][-1]['scope'], '/how_attack_works')

    def test_a_gap_between_the_cards_is_no_view(self):
        _plain, sents = self.sentences()
        doc, _prov, diag = self.go({'cards': [{'title': 'One two', 'first': 1, 'last': 1}, {'title': 'One two', 'first': 3, 'last': 3}, {'title': 'One two', 'first': 4, 'last': 4}], 'result': 2})
        self.assertEqual(diag['page'], 'result', diag.get('page_refused'))
        self.assertEqual(doc['attack_result'], sents[1] + ' [1]')

    def test_a_title_with_foreign_words_is_refused(self):
        _plain, _sents = self.sentences()
        doc, _prov, diag = self.go({'cards': [{'title': 'Aliens landed quietly', 'first': k, 'last': k} for k in (1, 2, 3)], 'result': 0})
        self.assertEqual(diag['page'], 'text')
        self.assertEqual(diag['page_refused'][0][:2], ['cards', 'CLAIM_UNSUPPORTED'])
        self.assertNotIn('Aliens', str(doc['how_attack_works']))


if __name__ == '__main__':
    unittest.main()
