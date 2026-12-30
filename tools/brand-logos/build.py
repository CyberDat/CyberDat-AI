#!/usr/bin/env python3
"""Developer tool: the brand logos of cyberdat-content from three pinned npm packages. Nothing of it runs on the site.

  build.py fetch DIR     download the three archives into DIR (the only step with a network) and check their hashes
  build.py build DIR     write resources/cover/brands: brands.json and png/*.png. Needs rsvg-convert, Pillow, no network
  build.py check         compare the files of the repository with brands.json, no network, standard library only

An archive counts only with the integrity value of the npm registry written below. The coloured originals hold gradients, masks and style
attributes that the SVG check of the site refuses on purpose. So they are drawn here, and the site gets PNG files with their hashes.
A picture of one colour with less than 3:1 on the cover is drawn in white; a picture of several colours is never recoloured, and it is
refused here if too little of it can be seen.
"""
import hashlib
import base64
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / 'wp-content/plugins/cyberdat-content/resources/cover/brands'
PACKAGES = {
    'lobehub': {'name': '@lobehub/icons-static-svg', 'version': '1.107.0', 'license': 'MIT',
                'url': 'https://registry.npmjs.org/@lobehub/icons-static-svg/-/icons-static-svg-1.107.0.tgz',
                'integrity': 'sha512-eCcev8PGmtOMm67S/bzLHM/XH9XOMbdv5PW8h2gfpT7O81DbD+dz+91+I5P9YPS1HdLXViXFsHZH/jUBBvJNcA==',
                'sha256': 'c3f6dd8001621c8e576f2b718cb0a2cea5ea988118b17b80d6a9fc95ee4ab225'},
    'logos': {'name': '@iconify-json/logos', 'version': '1.2.21', 'license': 'CC0-1.0',
              'url': 'https://registry.npmjs.org/@iconify-json/logos/-/logos-1.2.21.tgz',
              'integrity': 'sha512-iGTg0qaVfEvrmz7Cml9zDlv8S5wSOjn9Jg4MoTml9o/GKpMDbeF/tgtbPfR7/0UhzMnBfmmiKeyG6hlR3KpaaA==',
              'sha256': 'd4ba118bf759f999e7c83daeddeef6feb8d25d9fcbe915151ad9491e637a0300'},
    'simple': {'name': 'simple-icons', 'version': '16.41.0', 'license': 'CC0-1.0',
               'url': 'https://registry.npmjs.org/simple-icons/-/simple-icons-16.41.0.tgz',
               'integrity': 'sha512-29nOUWjDlGmcPn2IOPbYRsvDDPnQgtI3WHv2Fm/BD4eVe8rtdf+h07v4rAEco0B/jx9H3vsFjPbKZzrbzs/xbQ==',
               'sha256': '1c3449241d3069e6cdb778f64477ac7e4ebc5fff3e315a46b06d5386eceb42c1'},
}
# The lightest the left side of a cover can be: 96 % of 040B12 over a white photo (cover/render.php). CDCA_Logo_Brands holds the same values.
GROUND, WHITE, MIN_CONTRAST, MIN_VISIBLE = '0E151B', 'F1F6FC', 3.0, 0.35


def sha(data):
    return hashlib.sha256(data).hexdigest()


def light(rgb):
    c = [v / 255 / 12.92 if v / 255 <= .04045 else ((v / 255 + .055) / 1.055) ** 2.4 for v in rgb]
    return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]


def contrast(rgb):
    a, b = light(rgb), light(tuple(bytes.fromhex(GROUND)))
    return (max(a, b) + .05) / (min(a, b) + .05)


def archive(folder, key):
    p = PACKAGES[key]
    data = (Path(folder) / p['url'].rsplit('/', 1)[1]).read_bytes()
    assert 'sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode() == p['integrity'] and sha(data) == p['sha256'], key + ': wrong archive'
    return tarfile.open(fileobj=io.BytesIO(data))


def brands():
    seen, out = {}, []
    for line in (HERE / 'brands.txt').read_text(encoding='utf-8').splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        part = [p.strip() for p in line.split('|')]
        names = [n.strip() for n in part[1].split(',')]
        for n in names:
            k = re.sub(r'[\W_]+', '', n.lower())
            assert k and seen.setdefault(k, part[0]) == part[0], 'one name, two brands: ' + n
        package, icon = part[2].split(':') if part[2] != 'none' else ('none', '')
        out.append({'id': part[0], 'names': names, 'package': package, 'icon': icon, 'new': part[3:] == ['new']})
    assert len({b['id'] for b in out}) == len(out)
    return out


def draw(svg, name):
    from PIL import Image
    with tempfile.TemporaryDirectory() as t:
        source = Path(t) / 'a.svg'
        source.write_text(svg, encoding='utf-8')
        subprocess.run(['rsvg-convert', '--width=384', '--height=192', '--keep-aspect-ratio', '-o', t + '/a.png', str(source)], check=True)
        im = Image.open(t + '/a.png').convert('RGBA')
        im.load()
    im = im.crop(im.getchannel('A').point(lambda a: 255 if a > 8 else 0).getbbox())
    assert im.width <= 3 * im.height, name + ': a long inscription, not a mark'
    ink = seen = 0
    shades = {}
    for n, (r, g, b, a) in im.getcolors(im.width * im.height):
        if a < 128:
            continue
        ink += n
        seen += n * (contrast((r, g, b)) >= MIN_CONTRAST)
        if a >= 200:
            shades[r // 24, g // 24, b // 24] = shades.get((r // 24, g // 24, b // 24), 0) + n
    one = max(shades.values()) >= .97 * sum(shades.values())
    tone = 'original'
    if one and seen < .5 * ink:
        white = Image.new('RGBA', im.size, tuple(bytes.fromhex(WHITE)) + (0,))
        white.putalpha(im.getchannel('A'))
        im, tone, seen = white, 'white', ink
    assert seen >= MIN_VISIBLE * ink, '%s: only %d%% of it can be seen on a cover' % (name, 100 * seen / ink)
    out = io.BytesIO()
    im.save(out, 'PNG', optimize=True)
    return out.getvalue(), im.size, tone


def build(folder):
    lobe, logos, simple = (archive(folder, k) for k in ('lobehub', 'logos', 'simple'))
    icons = json.load(logos.extractfile('package/icons.json'))
    hexes = {i['slug']: i['hex'] for i in json.load(simple.extractfile('package/data/simple-icons.json'))}
    (OUT / 'png').mkdir(parents=True, exist_ok=True)
    for old in (OUT / 'png').glob('*.png'):
        old.unlink()
    out = []
    for b in brands():
        entry = {k: b[k] for k in ('id', 'names', 'package', 'icon', 'new')}
        if b['package'] == 'simple':
            assert b['icon'] in hexes, 'not in simple-icons: ' + b['icon']
            out.append(entry)
            continue
        if b['package'] == 'none':
            out.append(entry)
            continue
        if b['package'] == 'lobehub':
            path = 'icons/%s.svg' % b['icon']
            raw = lobe.extractfile('package/' + path).read()
            svg = raw.decode()
        else:
            i, path = icons['icons'][b['icon']], 'icons.json#' + b['icon']
            raw = json.dumps(i, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
            box = [i.get(k, icons.get(k, d)) for k, d in (('left', 0), ('top', 0), ('width', 16), ('height', 16))]
            svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="%s %s %s %s">%s</svg>' % (*box, i['body'])
        png, size, tone = draw(svg, b['id'])
        (OUT / 'png' / (b['id'] + '.png')).write_bytes(png)
        out.append({**entry, 'path': path, 'source_sha256': sha(raw), 'png_sha256': sha(png), 'width': size[0], 'height': size[1], 'tone': tone})
    data = {'version': 'cyberdat-brands/1', 'packages': PACKAGES, 'brands': out, 'simple_icons_hex': dict(sorted(hexes.items()))}
    text = json.dumps(data, ensure_ascii=False, indent=1)
    text = re.sub(r'\{\n\s+"id".*?\n\s+\}', lambda m: json.dumps(json.loads(m[0]), ensure_ascii=False), text, flags=re.S)
    text = re.sub(r'(?<="simple_icons_hex": )\{.*?\}', lambda m: json.dumps(json.loads(m[0]), separators=(',', ':')), text, flags=re.S)
    (OUT / 'brands.json').write_bytes(text.encode() + b'\n')
    print(len(out), 'brands,', sum('path' in b for b in out), 'pictures,', sum((OUT / 'png' / f.name).stat().st_size for f in (OUT / 'png').iterdir()) // 1024, 'KB; white:',
          ' '.join(b['id'] for b in out if b.get('tone') == 'white'))


def check():
    data = json.loads((OUT / 'brands.json').read_text(encoding='utf-8'))
    assert data['packages'] == PACKAGES
    keys = ('id', 'names', 'package', 'icon', 'new')
    assert [{k: b[k] for k in keys} for b in data['brands']] == [{k: b[k] for k in keys} for b in brands()], 'brands.json is stale'
    files = {b['id'] + '.png': b['png_sha256'] for b in data['brands'] if 'path' in b}
    assert {f.name: sha(f.read_bytes()) for f in (OUT / 'png').iterdir()} == files, 'a picture is not the recorded one'
    assert all(b['icon'] in data['simple_icons_hex'] for b in data['brands'] if b['package'] == 'simple')
    print(len(data['brands']), 'brands,', len(files), 'pictures: OK')


if __name__ == '__main__':
    if sys.argv[1:2] == ['fetch']:
        Path(sys.argv[2]).mkdir(parents=True, exist_ok=True)
        for key, p in PACKAGES.items():
            with urllib.request.urlopen(p['url'], timeout=60) as r:
                (Path(sys.argv[2]) / p['url'].rsplit('/', 1)[1]).write_bytes(r.read())
            archive(sys.argv[2], key)
    elif sys.argv[1:2] == ['build']:
        build(sys.argv[2])
    elif sys.argv[1:] == ['check']:
        check()
    else:
        sys.exit(__doc__)
