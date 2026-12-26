"""events.py HEADLINES.json OUT.json : one event = one group, with how much it matters. The model sees headlines only.

HEADLINES: [[date, publisher, headline, link], ...] from radar.py. The model groups and says what each event is; the points are counted
by code from what the model named, so that every point can be looked up."""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / 'workers' / 'content-c2'))
MODEL = 'gemma4:31b'
PARAMETERS = {'num_ctx': 16384, 'temperature': 0.0, 'max_output_tokens': 7000}
KINDS = ('breach', 'ransomware', 'police', 'attack', 'vulnerability', 'malware', 'fraud', 'policy', 'business', 'no_news')
NEWS = KINDS[:-2]                                          # adverts, opinions, guides, funding rounds are no news of this stream

GROUP = '''Below are numbered headlines of six security news sites from one week. Put headlines about the same event into one group: the same breach, the same arrest, the same flaw. A follow-up about the same event belongs to it. Two different victims or two different flaws are two events. A weekly round-up is a group of its own.

%s

Return JSON {"groups": [[0, 1], [2], ...]}: every number exactly once.'''
JUDGE = '''Each line is one event of a week in security, told by its headlines. Say for each:
- name: the event in 4 to 10 plain words, who and what
- kind: breach (data of people got out), ransomware, police (arrest, charges, sentence, a gang taken down), attack (a company or agency hacked or knocked out, no data named), vulnerability, malware (a campaign or program against many), fraud, policy (law, regulator, court), business (a deal, a product, a study, a number), no_news (opinion, advice, guide, advert, webinar, round-up)
- victim: who was hit, or the product with the flaw; "" when nobody
- known: 2 when most people in the world or in a large country know this victim or product, 1 when its trade or a small country knows it, 0 when hardly anybody does
- people: how many people, accounts or records the headlines name, as a number; 0 when they name none
- now: true when the headlines say that it is being attacked now, is not fixed yet, or services are still down

%s

Return JSON {"events": [{"n": 0, "name": "...", "kind": "breach", "victim": "...", "known": 1, "people": 0, "now": false}, ...]}, one for every line.'''


def points(event):
    """0 to 12: 2 for every further publisher up to 6, people 0-3, how known the victim is 0-2, still going on 0-1."""
    n, p = len(event['publishers']), event['people']
    return {'publishers': min(6, 2 * (n - 1)), 'people': 3 if p >= 10_000_000 else 2 if p >= 1_000_000 else 1 if p >= 100_000 else 0, 'known': event['known'], 'now': int(event['now'])}


def whole(groups, n):
    """Every headline once: a number named twice stays in its first group, a forgotten one is an event of its own."""
    seen, out = set(), []
    for g in groups:
        mine = [x for x in dict.fromkeys(g) if 0 <= x < n and x not in seen]
        seen.update(mine)
        if mine:
            out.append(sorted(mine))
    return sorted(out + [[x] for x in range(n) if x not in seen])


def apply(groups, fixes):
    """What a person corrected after reading the groups: {"join": [[1, 2]], "split": [3]}, numbers of headlines."""
    for a in fixes.get('split', []):
        groups = [[x for x in g if x != a] for g in groups] + [[a]]
    for js in fixes.get('join', []):
        hit = [g for g in groups if set(g) & set(js)]
        groups = [g for g in groups if g not in hit] + [sorted(x for g in hit for x in g)]
    return sorted(g for g in groups if g)


def ask(model, text, schema):
    from c2worker.ollama import Ollama
    return Ollama().chat(model, [{'role': 'user', 'content': text}], PARAMETERS, schema, 600)[0]


def main(source, out, fixes=None):
    rows, fixes = json.loads(Path(source).read_text(encoding='utf-8')), json.loads(Path(fixes).read_text(encoding='utf-8')) if fixes else {}
    cache = Path(out).with_suffix('.groups.json')
    if not cache.exists():
        text = GROUP % '\n'.join('%d. %s: %s' % (i, r[1], r[2]) for i, r in enumerate(rows))
        value = ask(MODEL, text, {'type': 'object', 'required': ['groups'], 'properties': {'groups': {'type': 'array', 'items': {'type': 'array', 'minItems': 1, 'items': {'type': 'integer', 'minimum': 0, 'maximum': len(rows) - 1}}}}})
        cache.write_text(json.dumps(value['groups']), encoding='utf-8')
    groups, events = apply(whole(json.loads(cache.read_text(encoding='utf-8')), len(rows)), fixes), []
    for k in range(0, len(groups), 25):
        part = groups[k:k + 25]
        text = JUDGE % '\n'.join('%d. %s' % (i, ' | '.join('%s: %s' % (rows[x][1], rows[x][2]) for x in g)) for i, g in enumerate(part))
        item = {'type': 'object', 'additionalProperties': False, 'required': ['n', 'name', 'kind', 'victim', 'known', 'people', 'now'], 'properties': {'n': {'type': 'integer', 'minimum': 0, 'maximum': len(part) - 1}, 'name': {'type': 'string', 'maxLength': 90},
                'kind': {'type': 'string', 'enum': list(KINDS)}, 'victim': {'type': 'string', 'maxLength': 60}, 'known': {'type': 'integer', 'minimum': 0, 'maximum': 2}, 'people': {'type': 'integer', 'minimum': 0}, 'now': {'type': 'boolean'}}}
        value = {x['n']: x for x in ask(MODEL, text, {'type': 'object', 'required': ['events'], 'properties': {'events': {'type': 'array', 'minItems': len(part), 'maxItems': len(part), 'items': item}}})['events']}
        for i, g in enumerate(part):
            e = dict(value[i], day=min(rows[x][0] for x in g)[:10], publishers=sorted({rows[x][1] for x in g}), headlines=g)
            e.update(fixes.get('events', {}).get(str(g[0]), {}))      # by the first headline: a wrong kind or a wrong number
            e['points'] = points(e)
            e['score'] = sum(e['points'].values())
            events.append(e)
    events.sort(key=lambda e: (e['day'], e['score'], e['people']), reverse=True)
    Path(out).write_text(json.dumps(events, ensure_ascii=False, indent=1), encoding='utf-8')
    return events


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    for e in main(*sys.argv[1:]):
        print(e['day'][5:], e['score'], e['kind'], '|', e['name'], '|', ' '.join(e['publishers']), '| people', e['people'], 'known', e['known'], 'now', int(e['now']), e['headlines'])
