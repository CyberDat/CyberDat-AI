"""Start-up gate for run/serve (pilot 3, 2026-12-11): the logon task started serve 70 s before the Ollama app, nothing
listened on 11434 and serve exited with "reachable beyond 127.0.0.1". Not running is waited for; beyond loopback is not."""
import contextlib
import io
import unittest

import helpers  # noqa: F401  (sys.path, as in the other tests)
from c2worker.__main__ import ollama_ready


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


def run(answers, wait=300):
    seq = iter(answers)
    last = [None]

    def probe():
        last[0] = next(seq, last[0])
        return last[0]
    c = Clock()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        r = ollama_ready(wait, probe=probe, sleep=c.sleep, clock=c)
    return r, c, out.getvalue()


class OllamaReady(unittest.TestCase):
    def test_loopback_at_once(self):
        r, c, out = run([(True, ['127.0.0.1:11434'])])
        self.assertEqual((r, c.sleeps, out), ((True, None), [], ''))

    def test_not_started_yet_is_waited_for(self):
        r, c, out = run([(False, [])] * 14 + [(True, ['127.0.0.1:11434'])])
        self.assertEqual(r, (True, None))
        self.assertEqual(len(c.sleeps), 14)
        self.assertIn('waiting for Ollama', out)
        self.assertEqual(out.count('\n'), 1)

    def test_never_started(self):
        r, c, _ = run([(False, [])], wait=60)
        self.assertEqual(r, (False, 'Ollama is not running: nothing listens on port 11434 after 60 s'))
        self.assertGreaterEqual(c.t, 60)

    def test_beyond_loopback_refuses_without_waiting(self):
        r, c, _ = run([(False, ['0.0.0.0:11434'])])
        self.assertEqual((r, c.sleeps), ((False, 'Ollama is reachable beyond 127.0.0.1: 0.0.0.0:11434'), []))
        r, _c, _ = run([(False, []), (False, ['127.0.0.1:11434', '[::]:11434'])])
        self.assertEqual(r, (False, 'Ollama is reachable beyond 127.0.0.1: 127.0.0.1:11434, [::]:11434'))


if __name__ == '__main__':
    unittest.main()
