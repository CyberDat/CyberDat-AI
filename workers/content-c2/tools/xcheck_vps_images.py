"""Cross-check of the image profiles with the VPS sanitizer (release c2-v3.1@2026-12-12.2).

  python tools/xcheck_vps_images.py <vps commit, e.g. 4d3e9b93> [dir with .webp/.png files ...]

The VPS files error.php, image.php and image-codec.php are taken from the given commit with git (not part of this
branch) and run in the pinned offline WordPress image (docker --network none): CDCA_C2_Image::limit and ::sanitize,
i.e. the real container check plus the lossless GD re-encode with its cap. The same bytes go through this worker's
images.check (Pillow re-encode) under c2-illustrations/1 and /2. Cases: the contract image fixtures, synthetic noisy
lossless frames on both sides of the 1.5 MiB and 2 MiB caps, an unknown profile, and every image file of the given
directories (for example the worker's own exports). A case agrees when both accept, or both refuse; refusal codes are
reported side by side (the VPS reports an oversize re-encode as IMAGE_DECODE or IMAGE_SIZE). Exit 1 on a disagreement
that the worker accepts and the VPS refuses (an upload that would fail); the opposite (worker stricter) is listed.
"""
import base64
import hashlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]
sys.path.insert(0, str(ROOT))

from c2worker import images  # noqa: E402

IMAGE = 'wordpress@sha256:bb954f75881438923ce702aa48d360a2a45f66ff3b4a1e45aac4876d5c007676'
VPS_FILES = ('error.php', 'image.php', 'image-codec.php')
POLICIES = ('c2-illustrations/1', 'c2-illustrations/2')

HARNESS = r'''<?php
declare(strict_types=1);
define('ABSPATH', '/isolated/');
require '/w/error.php'; require '/w/image.php';
$out = [];
foreach (json_decode(file_get_contents('/w/cases.json')) as $c) {
    $data = file_get_contents('/w/' . $c->file);
    try {
        $meta = (object)['bytes' => strlen($data), 'sha256' => hash('sha256', $data), 'mime' => $c->mime,
                         'width' => $c->width, 'height' => $c->height];
        $r = CDCA_C2_Image::sanitize($data, $meta, '/usr/bin/php', $c->policy);
        $out[] = ['PASS', $r['receipt']['sanitized_bytes']];
    } catch (CDCA_C2_Error $e) { $out[] = [$e->getMessage(), null]; }
    catch (Throwable $e) { $out[] = ['PHP_' . get_class($e), null]; }
}
echo json_encode($out);
'''


def synthetic_frames():
    import numpy as np
    from PIL import Image
    rng = np.random.default_rng(20261212)
    base = np.zeros((900, 1600, 3), dtype=np.uint8)
    base[:] = np.linspace(20, 200, 1600, dtype=np.uint8)[None, :, None]
    noise = rng.integers(0, 256, (900, 1600, 3), dtype=np.uint8)
    for rows in (300, 340, 380, 420, 460):
        a = base.copy()
        a[:rows] = noise[:rows]
        buf = io.BytesIO()
        Image.fromarray(a).save(buf, format='WEBP', lossless=True, method=4)
        yield 'noise-%d-rows.webp' % rows, buf.getvalue()


def worker_decision(data, mime, w, h, policy):
    try:
        images.check(data, mime, w, h, hashlib.sha256(data).hexdigest(), policy)
        return 'PASS'
    except images.ImageRejected as e:
        return e.code


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    commit, dirs = sys.argv[1], [Path(d) for d in sys.argv[2:]]
    from PIL import Image
    fixtures = json.loads((REPO / 'schemas/content-agent-c2/v2.3/image-fixtures.json').read_text(encoding='utf-8'))
    fx = fixtures['base64']
    files = [('fixture-' + k, base64.b64decode(v)) for k, v in sorted(fx.items()) if isinstance(v, str)]
    files += list(synthetic_frames())
    for d in dirs:
        for p in sorted(d.glob('*')):
            if p.suffix.lower() in ('.webp', '.png') and '-full' not in p.name:
                files.append((d.name + '/' + p.name, p.read_bytes()))
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        for name in VPS_FILES:
            blob = subprocess.check_output(['git', 'show', '%s:wp-content/plugins/cyberdat-content/includes/c2/%s' % (commit, name)],
                                           cwd=REPO)
            (t / name).write_bytes(blob)
        (t / 'h.php').write_text(HARNESS, encoding='utf-8', newline='\n')
        cases, meta = [], []
        for i, (name, data) in enumerate(files):
            fn = 'f%03d' % i
            (t / fn).write_bytes(data)
            try:
                im = Image.open(io.BytesIO(data))
                w, h = im.size
            except Exception:  # noqa: BLE001 - a broken fixture keeps its declared defaults
                w, h = 1600, 900
            mime = 'image/png' if data.startswith(b'\x89PNG') else 'image/webp'
            for pol in POLICIES + ('c2-illustrations/9',):
                if pol.endswith('/9') and i:          # the unknown profile once is enough
                    continue
                cases.append({'file': fn, 'mime': mime, 'width': w, 'height': h, 'policy': pol})
                meta.append((name, len(data), pol, worker_decision(data, mime, w, h, pol) if not pol.endswith('/9')
                             else _unknown(data, mime, w, h)))
        (t / 'cases.json').write_text(json.dumps(cases), encoding='utf-8')
        cmd = ['docker', 'run', '--rm', '--network', 'none', '-v', '%s:/w' % tmp, '--entrypoint', 'sh', IMAGE, '-c',
               'ln -sf /usr/local/bin/php /usr/bin/php && php /w/h.php']
        out = subprocess.run(cmd, capture_output=True, timeout=900)
        if out.returncode != 0:
            print('docker failed', out.returncode, out.stderr.decode('utf-8', 'replace')[-800:])
            return 2
        vps = json.loads(out.stdout.decode('utf-8'))
    agree, worse, stricter = 0, [], []
    for (name, size, pol, wk), (v, clean) in zip(meta, vps):
        ok_w, ok_v = wk == 'PASS', v == 'PASS'
        if ok_w == ok_v:
            agree += 1
        elif ok_w and not ok_v:
            worse.append((name, size, pol, wk, v))
        else:
            stricter.append((name, size, pol, wk, v, clean))
    print('VPS %s sanitizer vs worker images.check: %d cases, same decision: %d' % (commit, len(meta), agree))
    for name, size, pol, wk, v in worse:
        print('  WORKER ACCEPTS, VPS REFUSES', name, size, pol, wk, v)
    for row in stricter:
        print('  worker stricter (refuses, VPS accepts)', *row)
    by = {}
    for (name, size, pol, wk), (v, clean) in zip(meta, vps):
        if not name.startswith('fixture-'):
            by.setdefault(name, {})[pol] = (wk, v, clean)
    for name, d in by.items():
        print('  %-44s %9d bytes  /1 worker %-10s vps %-10s  /2 worker %-10s vps %-10s vps re-encode %s'
              % (name[-44:], dict((n, s) for n, s, _p, _w in meta)[name], d['c2-illustrations/1'][0], d['c2-illustrations/1'][1],
                 d['c2-illustrations/2'][0], d['c2-illustrations/2'][1], d['c2-illustrations/2'][2]))
    print('RESULT', 'FAIL' if worse else 'PASS')
    return 1 if worse else 0


def _unknown(data, mime, w, h):
    try:
        images.check(data, mime, w, h, hashlib.sha256(data).hexdigest(), 'c2-illustrations/9')
        return 'PASS'
    except images.ImageRejected as e:
        return e.code


if __name__ == '__main__':
    sys.exit(main())
