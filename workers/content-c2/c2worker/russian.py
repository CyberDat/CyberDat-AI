"""The Russian text of a finished article on its way to the server, beside C2: protocol tr-1, with the keys, the limit of requests and
the retries of the worker. The server cuts the article into texts and says which draft is waiting; translate.py does the work. A server
that does not know the protocol answers 426: then there is nothing to translate, and no article suffers from it.

With tr-1 the server also says whether it tells the owner about a finished article itself (its Telegram is on and its listener is
alive). Then the old message of the PC is left out; messages about errors and the one of the morning stay."""
import re
import threading

from . import translate
from .ainews.channel import Channel
from .article import PipelineFailed
from .transport import ApiError, AuthFailure, TransportError

NOT_THERE = 'UNSUPPORTED_PROTOCOL'


class Wire(Channel):
    protocol = 'tr-1'

    def claim(self, job=None):
        """(task or None, reason): the texts of this draft, or of the freshest one that waits."""
        got = self._call('claim', job_id=job)
        task = got.get('task')
        if task is not None and not (isinstance(task, dict) and isinstance(task.get('job_id'), int) and isinstance(task.get('version'), int) and isinstance(task.get('texts_sha256'), str)
                                     and isinstance(task.get('names'), list) and isinstance(task.get('texts'), list) and task['texts']
                                     and all(isinstance(t, dict) and all(isinstance(t.get(k), str) for k in ('id', 'kind', 'text')) for t in task['texts'])):
            raise TransportError('RESPONSE_SCHEMA')
        return task, str(got.get('reason') or '')

    def complete(self, task, ru, model):
        return self._call('complete', job_id=task['job_id'], version=task['version'], texts_sha256=task['texts_sha256'], model=model,
                          texts={k: v for k, v in ru.items() if v}, english=[k for k, v in ru.items() if not v])

    def tells(self, job):
        """True when the server sends the message about this draft."""
        return self._call('status', job_id=job).get('telegram') is True


class Closing(threading.Event):
    """serve stops: the translation is dropped, the server offers the draft again."""

    def __init__(self, runner):
        super().__init__()
        self.r = runner

    def is_set(self):
        return super().is_set() or self.r.closing or (self.r.stopping or {}).get('mode') == 'now'


class Russian:
    def __init__(self, runner):
        self.r, self.wire, self.known = runner, Wire(runner.w.transport, runner.w.build), True

    def _failed(self, what, e):
        code = getattr(e, 'code', None) or type(e).__name__
        if code != NOT_THERE or self.known:              # a server without tr-1 is told of once
            self.r.w.event(what, code=code)
        self.known = code != NOT_THERE
        return code

    def tells(self, job):
        try:
            got = self.wire.tells(job)
            self.known = True
            return got
        except AuthFailure:
            raise
        except Exception as e:  # noqa: BLE001 - in doubt the old message comes
            self._failed('translation_status', e)
            return False

    def step(self, job=None):
        """One article. Whatever goes wrong here is no error of the worker: the owner reads it in English then."""
        w = self.r.w
        try:
            task, reason = self.wire.claim(job)
            self.known = True
            if task is None:
                return {'status': 'skipped', 'reason': reason or 'nothing_waiting'}
            t0 = w.monotonic()
            model = self.r.ai.model({'translate': task['texts_sha256']}, t0 + translate.SECONDS)
            model.cancel = Closing(self.r)
            ru, report = translate.run(model, task['texts'], [n for n in task['names'] if isinstance(n, str)])
            ack = self.wire.complete(task, ru, model.name)
            self.r.store.drop_answers(model.input)
        except AuthFailure:
            raise
        except PipelineFailed as e:
            w.event('translation', job_id=job, code=e.code)
            return {'status': 'skipped', 'reason': e.code}
        except (ApiError, TransportError) as e:
            return {'status': 'skipped', 'reason': self._failed('translation', e)}
        out = {'status': 'translated', 'job_id': task['job_id'], 'version': task['version'], 'texts': len(ru), 'english': sum(1 for v in ru.values() if not v),
               'asked_again': sum(1 for x in report if x['try'] == 1), 'seconds': round(w.monotonic() - t0), 'kept': bool(ack.get('kept'))}
        w.event('translation', **{k: v for k, v in out.items() if k != 'status'}, why=sorted({re.sub('“[^”]*”', '“…”', f) for x in report for f in x['wrong']})[:6])
        return out
