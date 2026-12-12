"""Illustration files for c2-illustrations/1 (ILLUSTRATIONS-v3.1): metadata-free export and the paired local check
that runs on every file before it is uploaded.

export_pair(image) -> hero 1600x900 and social 1200x630 (centre crop to the aspect, Lanczos resize), each encoded as
lossy WEBP (VP8, no EXIF/XMP/ICC) or, if that does not fit, PNG with structural chunks only; quality is lowered until
the file fits the negotiated profile: 1,572,864 bytes (c2-illustrations/1) or 2,097,152 bytes (c2-illustrations/2). check(data, mime, width, height, sha256) mirrors the server decision on the
exact bytes: size cap, declared hash, content signature vs MIME, container structure (PNG: IHDR/PLTE/tRNS/IDAT/IEND
with valid lengths and CRCs, nothing after IEND; WEBP: VP8/VP8L/VP8X/ALPH only, RIFF length exact, no animation),
exact dimensions, single frame, full decode, and the server's metadata-free re-encode still within the cap.
Raises ImageRejected(code) with the contract code (IMAGE_SIZE, IMAGE_HASH, IMAGE_MIME, IMAGE_METADATA, IMAGE_ANIMATION,
IMAGE_DIMENSIONS, IMAGE_DECODE). Written from the contract text; compared with the oracle on the 13 image vectors.
"""
import hashlib
import io
import zlib

from PIL import Image, ImageFilter, UnidentifiedImageError

from . import ILLUSTRATIONS_LIMITS, ILLUSTRATIONS_POLICY

MAX_BYTES = ILLUSTRATIONS_LIMITS[ILLUSTRATIONS_POLICY]      # profile 1 (the contract default)
HERO = (1600, 900)
SOCIAL = (1200, 630)
SIZES = (HERO, SOCIAL)
PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
PNG_CHUNKS = (b'IHDR', b'PLTE', b'tRNS', b'IDAT', b'IEND')
WEBP_CHUNKS = (b'VP8 ', b'VP8L', b'VP8X', b'ALPH')
Image.MAX_IMAGE_PIXELS = 1600 * 900 * 4   # decompression-bomb guard far above the two allowed sizes


class ImageRejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _need(ok, code):
    if not ok:
        raise ImageRejected(code)


def sniff(data):
    if data.startswith(PNG_SIGNATURE):
        return 'image/png'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'
    return None


def _png_structure(data):
    pos, end = 8, False
    while pos < len(data):
        _need(pos + 12 <= len(data), 'IMAGE_DECODE')
        size = int.from_bytes(data[pos:pos + 4], 'big')
        tag = data[pos + 4:pos + 8]
        _need(pos + 12 + size <= len(data), 'IMAGE_DECODE')
        payload = data[pos + 8:pos + 8 + size]
        _need(zlib.crc32(tag + payload) & 0xffffffff == int.from_bytes(data[pos + 8 + size:pos + 12 + size], 'big'), 'IMAGE_DECODE')
        _need(tag in PNG_CHUNKS, 'IMAGE_METADATA')
        pos += size + 12
        if tag == b'IEND':
            end = True
            break
    _need(end and pos == len(data), 'IMAGE_DECODE')


def _webp_structure(data):
    _need(int.from_bytes(data[4:8], 'little') + 8 == len(data), 'IMAGE_DECODE')
    pos = 12
    while pos < len(data):
        _need(pos + 8 <= len(data), 'IMAGE_DECODE')
        tag = data[pos:pos + 4]
        size = int.from_bytes(data[pos + 4:pos + 8], 'little')
        _need(tag not in (b'ANIM', b'ANMF'), 'IMAGE_ANIMATION')
        _need(tag in WEBP_CHUNKS, 'IMAGE_METADATA')
        pos += 8 + size + (size % 2)
    _need(pos == len(data), 'IMAGE_DECODE')


def limit(policy):
    _need(policy in ILLUSTRATIONS_LIMITS, 'UNSUPPORTED_PROTOCOL')
    return ILLUSTRATIONS_LIMITS[policy]


def check(data, mime, width, height, sha256_hex, policy=ILLUSTRATIONS_POLICY):
    """The local pre-upload check of one file under an image profile (the original and the server's sanitized
    re-encode both within its cap). Returns {'sha256', 'bytes', 'mime', 'width', 'height'}."""
    cap = limit(policy)
    _need(0 < len(data) <= cap, 'IMAGE_SIZE')
    _need(hashlib.sha256(data).hexdigest() == sha256_hex, 'IMAGE_HASH')
    kind = sniff(data)
    _need(kind is not None and mime == kind, 'IMAGE_MIME')
    if kind == 'image/png':
        _png_structure(data)
    else:
        _webp_structure(data)
    try:
        im = Image.open(io.BytesIO(data))
        _need(im.size == (width, height) and (width, height) in SIZES, 'IMAGE_DIMENSIONS')
        _need(getattr(im, 'n_frames', 1) == 1, 'IMAGE_ANIMATION')
        im.load()
        # the server re-encodes accepted pixels without metadata; that copy must still fit the cap
        clean = io.BytesIO()
        rgb = im.convert('RGB')
        rgb.info.clear()
        rgb.save(clean, format='PNG' if kind == 'image/png' else 'WEBP', **({} if kind == 'image/png' else {'lossless': True, 'method': 4}))
        _need(len(clean.getvalue()) <= cap, 'IMAGE_SIZE')
    except ImageRejected:
        raise
    except (ValueError, OSError, UnidentifiedImageError, Image.DecompressionBombError):
        raise ImageRejected('IMAGE_DECODE')
    return {'sha256': sha256_hex, 'bytes': len(data), 'mime': kind, 'width': width, 'height': height}


def trim_letterbox(im, dark=14, max_fraction=0.2):
    """Remove flat dark bars a model sometimes draws at the top / bottom (or sides) of a frame (STYLE.md: no empty black
    areas). A bar is a run of edge rows whose every pixel stays below `dark`; at most max_fraction per edge."""
    import numpy as np
    a = np.asarray(im.convert('L'))
    h, w = a.shape
    rows = a.max(axis=1) < dark
    cols = a.max(axis=0) < dark

    def run(flags, limit):
        n = 0
        while n < limit and flags[n]:
            n += 1
        return n
    top, bottom = run(rows, int(h * max_fraction)), run(rows[::-1], int(h * max_fraction))
    left, right = run(cols, int(w * max_fraction)), run(cols[::-1], int(w * max_fraction))
    if top + bottom + left + right == 0:
        return im
    return im.crop((left, top, w - right, h - bottom))


def fit(image, size):
    """Letterbox bars removed, centre crop to the target aspect, then Lanczos resize; RGB, no metadata carried over."""
    im = trim_letterbox(image.convert('RGB'))
    w, h = im.size
    tw, th = size
    if w * th > h * tw:            # too wide: crop the sides
        nw = h * tw // th
        box = ((w - nw) // 2, 0, (w - nw) // 2 + nw, h)
    else:                          # too tall: crop top and bottom
        nh = w * th // tw
        box = (0, (h - nh) // 2, w, (h - nh) // 2 + nh)
    out = im.crop(box).resize(size, Image.LANCZOS)
    clean = Image.new('RGB', size)
    clean.paste(out)
    return clean


# The server re-encodes the accepted pixels losslessly and refuses (IMAGE_SIZE) when that copy exceeds the cap, so the
# pixel entropy matters, not only the file size: a 1600x900 FLUX frame with rain and smoke can need ~1.9 MiB lossless.
# Ladder (first step whose exact bytes pass check() wins): WEBP quality, then a light Gaussian smoothing radius. Under
# c2-illustrations/2 (2 MiB) the first step (quality 90, no smoothing) normally passes: smoothing is only a fallback.
LADDER = ((90, 0.0), (85, 0.0), (85, 0.5), (80, 0.7), (80, 0.9), (75, 1.1), (70, 1.4), (60, 1.8))


def encode(im, prefer='image/webp', quality=90):
    """Metadata-free bytes: lossy WEBP (VP8) at quality, or optimised PNG. Returns (mime, bytes)."""
    buf = io.BytesIO()
    if prefer == 'image/webp':
        im.save(buf, format='WEBP', quality=quality, method=6, exif=b'', icc_profile=None)
        return 'image/webp', buf.getvalue()
    im.save(buf, format='PNG', optimize=True)
    return 'image/png', buf.getvalue()


def export_one(image, size, prefer='image/webp', policy=ILLUSTRATIONS_POLICY):
    """(mime, data, digest, step) of the first ladder step whose bytes pass check() (incl. the lossless re-encode cap)."""
    base = fit(image, size)
    for step, (quality, radius) in enumerate(LADDER):
        im = base.filter(ImageFilter.GaussianBlur(radius)) if radius else base
        for mime in ((prefer,) if prefer == 'image/webp' else (prefer, 'image/webp')):
            mime, data = encode(im, mime, quality)
            digest = hashlib.sha256(data).hexdigest()
            try:
                check(data, mime, size[0], size[1], digest, policy)
            except ImageRejected as e:
                if e.code != 'IMAGE_SIZE':
                    raise
                continue
            return mime, data, digest, step
    raise ImageRejected('IMAGE_SIZE')


def export_pair(image, prefer='image/webp', policy=ILLUSTRATIONS_POLICY):
    """One variant: {'hero': {...}, 'social': {...}} with mime, width, height, bytes, sha256, data and ladder step; every
    file has passed check() on its exact bytes."""
    out = {}
    for name, size in (('hero', HERO), ('social', SOCIAL)):
        mime, data, digest, step = export_one(image, size, prefer, policy)
        out[name] = {'mime': mime, 'width': size[0], 'height': size[1], 'bytes': len(data), 'sha256': digest, 'data': data,
                     'ladder_step': step}
    return out
