"""ops/ollama-log.ps1: every start of Ollama has its own server.log, the five before it stay."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

OPS = Path(__file__).resolve().parents[1] / 'ops'


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class NewLog(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)

    def start(self):
        p = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(OPS / 'ollama-log.ps1'), '-Dir', str(self.dir)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def log(self, text, at):
        (self.dir / 'server.log').write_text(text, encoding='utf-8')
        os.utime(self.dir / 'server.log', (at, at))

    def old(self):
        return [p.read_text(encoding='utf-8') for p in sorted(self.dir.glob('server-20*.log'))]

    def test_the_five_newest_stay_and_nothing_else_is_touched(self):
        for name in ('server-1.log', 'server-5.log', 'app.log'):
            (self.dir / name).write_text('of the tray app', encoding='utf-8')
        for i in range(7):
            self.log('run %d' % i, 1798790400 + 86400 * (i // 2))        # two starts in the same second, too
            self.assertEqual(self.start(), '')
            self.assertFalse((self.dir / 'server.log').exists())
        self.assertEqual(self.old(), ['run %d' % i for i in range(2, 7)])
        self.assertEqual({(self.dir / n).read_text(encoding='utf-8') for n in ('server-1.log', 'server-5.log', 'app.log')}, {'of the tray app'})

    def test_nothing_to_rename(self):
        self.assertEqual((self.start(), self.old()), ('', []))

    def test_a_log_in_use_stops_nothing(self):
        self.log('still written', 1798790400)
        with open(self.dir / 'server.log', 'rb'):                        # Python opens it so that nobody can rename it
            self.assertIn('log not renewed', self.start())
        self.assertEqual((self.dir / 'server.log').read_text(encoding='utf-8'), 'still written')


if __name__ == '__main__':
    unittest.main()
