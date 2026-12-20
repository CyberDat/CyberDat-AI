"""Offline text run: python run_texts.py <worker_dir> <proto_dir> [story,...]
Reads <proto_dir>/inputs/<story>.json, writes <proto_dir>/texts/<story>.{json,md,check.json}. Nothing is sent anywhere
except to the local Ollama (127.0.0.1:11434)."""
import json
import sys
import time
import urllib.request
from pathlib import Path

import ainews
import gpu_guard

MODEL = 'gemma4:31b'
NUM_CTX = 16384            # the C2 worker warms gemma with this context: no reload
REPAIRS = 2


def chat(system, user, temperature=0.4, timeout=900):
    body = {'model': MODEL, 'stream': False, 'keep_alive': '30m', 'format': ainews.SCHEMA,
            'options': {'temperature': temperature, 'num_ctx': NUM_CTX},
            'messages': [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]}
    req = urllib.request.Request('http://127.0.0.1:11434/api/chat', data=json.dumps(body).encode('utf-8'),
                                 headers={'Content-Type': 'application/json'})
    t0 = time.time()
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
        out = json.loads(r.read().decode('utf-8'))
    return json.loads(out['message']['content']), round(time.time() - t0, 1)


def main():
    worker_dir, proto = sys.argv[1], Path(sys.argv[2])
    names = sys.argv[3].split(',') if len(sys.argv) > 3 and sys.argv[3] else sorted(p.stem for p in (proto / 'inputs').glob('*.json'))
    out = proto / (sys.argv[4] if len(sys.argv) > 4 else 'texts')
    out.mkdir(exist_ok=True)
    for name in names:
        ok, why = gpu_guard.check(worker_dir, needed_min=15)
        print(name, 'guard:', why, flush=True)
        if not ok:
            print('STOP: GPU guard', flush=True)
            return 2
        story = json.loads((proto / 'inputs' / (name + '.json')).read_text(encoding='utf-8'))
        today = story.get('as_of') or time.strftime('%Y-%m-%d')   # as_of: the day a daily run would have seen it
        system, user = ainews.prompt(story, today)
        doc, secs = chat(system, user)
        rounds = [{'call': 'draft', 's': secs, 'findings': ainews.check(doc, story, today)}]
        for i in range(REPAIRS):
            if not rounds[-1]['findings']:
                break
            s2, u2 = ainews.repair_prompt(story, today, doc, rounds[-1]['findings'])
            doc, secs = chat(s2, u2, temperature=0.2)
            rounds.append({'call': 'repair%d' % (i + 1), 's': secs, 'findings': ainews.check(doc, story, today)})
        (out / (name + '.json')).write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding='utf-8')
        (out / (name + '.md')).write_text(ainews.markdown(doc, story), encoding='utf-8')
        (out / (name + '.check.json')).write_text(json.dumps(
            {'model': MODEL, 'as_of': today, 'rounds': rounds, 'words': ainews.words(doc), 'decision': doc['selection']['decision']},
            ensure_ascii=False, indent=1), encoding='utf-8')
        print(name, doc['selection']['decision'], ainews.words(doc), 'words;',
              ' -> '.join('%s %ss %d' % (r['call'], r['s'], len(r['findings'])) for r in rounds), flush=True)
        for f in rounds[-1]['findings']:
            print('   left:', f['message'][:200], flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
