"""The command that starts ComfyUI: this PC only, and no browser."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import helpers  # noqa: F401  (the path of c2worker, as in the other tests)
from c2worker import comfy


class StartCommand(unittest.TestCase):
    def test_loopback_and_no_browser_tab(self):
        with tempfile.TemporaryDirectory() as root:
            exe = Path(root) / 'python_embeded' / 'python.exe'
            exe.parent.mkdir()
            exe.write_bytes(b'')
            client = comfy.Comfy(root=root, sleep=lambda s: None)
            answers = iter([False, True])
            with mock.patch.object(client, 'alive', lambda: next(answers)), \
                    mock.patch.object(client, '_call', return_value=dict.fromkeys(comfy.REQUIRED_NODES, {})), \
                    mock.patch.object(comfy, 'textgen_inputs', return_value={}), \
                    mock.patch.object(comfy, '_official', return_value=['']), \
                    mock.patch.object(comfy.subprocess, 'Popen') as popen:
                client.start()
        args = popen.call_args[0][0]
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(args.count('--disable-auto-launch'), 1)
        self.assertNotIn('--auto-launch', args)
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == '--listen'], ['127.0.0.1'])
        self.assertEqual(args[args.index('--port') + 1], '8188')


if __name__ == '__main__':
    unittest.main()
