"""The model of one article: every question of the writer goes through here.

It is asked until there is an answer or the time of the job is over: an Ollama that is gone, hangs or breaks off is no reason to
stop. Every answer is kept until the server has the article (storage.answers), under the hash of its question. Whatever stops the
work, the next attempt at the same input goes on behind the last answer, and no question is asked twice."""
import hashlib
import json
import math
import threading

from .article import PipelineFailed
from .ollama import CallFailed
from .writer_page import read, sensible

CONTEXT = 16384              # tokens the model holds: question, source and answer
HOTTEST = 0.7                # the highest temperature the contract allows
PATIENCE = 90                # seconds for one answer, loading the model included
TRIES = 3                    # so often a question is asked anew when its answer is no good, each time a little warmer
SAVE_EVERY = 3               # seconds: short answers are saved together, a long one at once


class Model:
    def __init__(self, ollama, store, monotonic, job, deadline, cancel=None):
        generation = job['input']['generation']
        self.ollama, self.store, self.monotonic = ollama, store, monotonic
        self.name, self.digest = generation['allowed_models'][0]['name'], generation['allowed_models'][0]['digest']
        self.input = job['input_sha256']
        self.deadline = min(deadline, monotonic() + generation['total_generation_seconds'] - 1)
        self.cancel = cancel or threading.Event()
        self.kept = store.answers(self.input)            # {hash of the question: [text, first word, ms, tokens in, tokens out]}
        self.saved_at = monotonic()
        self.counted = set()
        self.sums = {}                                   # stage -> what its answers took, for the provenance
        self.fresh = 0                                   # answers of this run, without the kept ones
        self.trouble = []                                # what went wrong on the way, for the diagnostics

    # ------------------------------------------------------------ questions
    def text(self, stage, question, limit, heat=0.0, turn=0):
        """An answer in words, or ''."""
        return self._ask(stage, question, limit, heat, None, sensible, turn)[0] or ''

    def json(self, stage, question, limit, shape, heat=0.0, turn=0):
        """An answer in this shape, or None. The same question in another turn is a new question."""
        got, _first = self._ask(stage, question, limit, heat, shape, lambda t: read(t, shape) is not None, turn)
        return read(got, shape) if got else None

    def yes(self, stage, question):
        """How sure the answer is yes: the logarithm of the odds of yes against no."""
        got, first = self._ask(stage, question, 1, good=lambda t: True)
        odds = {}
        for word in ('yes', 'no'):
            odds[word] = sum(math.exp(p) for start, p in first.items() if start.strip() and word.startswith(start.strip().lower()))
        if not any(odds.values()):                       # a model that gives no probabilities: the word itself
            odds = {word: float((got or '').strip().lower().startswith(word[0])) for word in ('yes', 'no')}
        return math.log(max(odds['yes'], 1e-9) / max(odds['no'], 1e-9))

    # ------------------------------------------------------------ one question, one good answer
    def _ask(self, stage, question, limit, heat=0.0, shape=None, good=None, turn=0):
        """(answer, {first word: log probability}); (None, {}) when no answer was good."""
        talk = question if isinstance(question, list) else [{'role': 'user', 'content': question}]
        for again in range(TRIES):
            options = {'num_ctx': CONTEXT, 'temperature': min(HOTTEST, heat + 0.3 * again), 'num_predict': limit}
            key = json.dumps([self.name, talk, options, shape, turn, again], ensure_ascii=False)
            key = hashlib.sha256(key.encode()).hexdigest()[:24]
            if key not in self.kept:
                self.kept[key] = self._wait_for(stage, talk, options, shape)
                if limit > 1 or self.monotonic() - self.saved_at > SAVE_EVERY:
                    self.save()
            self._count(stage, key, options)
            if good(self.kept[key][0]):
                return self.kept[key][0], self.kept[key][1]
            self.trouble.append('no good answer')
        return None, {}

    def _wait_for(self, stage, talk, options, shape):
        """The answer of Ollama, however often it has to be asked."""
        pause = 2
        while True:
            left = self.deadline - self.monotonic()
            if left < 5:
                self.save()
                found = self.diagnostics()               # the model did answer: it was the time that ran out
                found['diagnostics']['time_over'] = self.fresh > 0
                raise PipelineFailed('MODEL_UNAVAILABLE', stage, True, found)
            try:
                first_word = 8 if options['num_predict'] == 1 else 0
                got, meta = self.ollama.say(self.name, talk, options, shape, min(PATIENCE, left), self.cancel, first_word)
                numbers = [int(meta.get(k) or 0) for k in ('duration_ms', 'input_tokens', 'output_tokens')]
                self.fresh += 1
                return [got, meta.get('first') or {}, *numbers]
            except CallFailed as e:
                self.trouble.append(e.outcome)
            if self.cancel.is_set() or self.cancel.wait(min(pause, max(0, left - 5))):
                self.save()
                raise PipelineFailed('CANCELLED', stage)
            pause = min(2 * pause, 30)

    def save(self):
        self.store.put_answers(self.input, self.kept)
        self.saved_at = self.monotonic()

    # ------------------------------------------------------------ what it took
    def diagnostics(self):
        return {'calls': [], 'diagnostics': {'trouble': self.trouble[-20:]}}

    def _count(self, stage, key, options):
        one = self.sums.setdefault(stage, {'answers': 0, 'temperature': 0, 'max_output_tokens': 1, 'ms': 0, 'input': 0, 'output': 0})
        one['temperature'] = max(one['temperature'], options['temperature'])
        one['max_output_tokens'] = max(one['max_output_tokens'], options['num_predict'])
        if key in self.counted:
            return
        self.counted.add(key)
        _text, _first, ms, read_in, told = self.kept[key]
        for k, v in (('answers', 1), ('ms', ms), ('input', read_in), ('output', told)):
            one[k] += v

    def calls(self):
        """The provenance of the contract: one entry for the drafts, one for the checks."""
        out = []
        for stage in ('draft', 'verify'):
            one = self.sums.get(stage)
            if one:
                out.append({'stage': stage, 'answers': one['answers'],
                            'parameters': {'num_ctx': CONTEXT, 'temperature': one['temperature'], 'max_output_tokens': one['max_output_tokens']},
                            'duration_ms': one['ms'], 'tokens': tokens_used(one['input'], one['output'])})
        return out


def tokens_used(read_in, told):
    return {'input': read_in, 'output': told, 'unavailable_reason': None}
