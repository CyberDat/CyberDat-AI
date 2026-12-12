"""Screen montage (STYLE.md section 3, the owner standard for screens): FLUX draws every monitor as a flat chroma-key
green panel; this module finds the panels, renders harmless terminal output by code and maps it into each panel in
perspective, with a light glass finish. At most 4 screens get content; the largest is the main one. A panel whose
corners are hidden (fill < MIN_FILL of its quad) or that is too small gets no text: it becomes a dark panel and is
listed in the report. No green pixel is left in the frame.

Screen content is harmless real tool output only: nmap -sV / tcpdump / an IDS log for the cyber style, a local model
terminal and its speed for ai_news. Addresses only from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
domains example.com / example.org. No exploit, no CVE, no logo or banner.
"""
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

MIN_AREA = 0.008      # of the frame
MIN_FILL = 0.65       # component pixels / quad area
MAX_SCREENS = 4
PANEL = (16, 18, 26)
FONT_PATHS = ('C:/Windows/Fonts/consola.ttf', 'DejaVuSansMono.ttf')

W_, G_, C_, D_, V_, P_, B_ = (225, 228, 232), (80, 250, 123), (90, 220, 230), (140, 146, 158), (180, 156, 255), (155, 92, 255), (98, 160, 255)
Y_ = (241, 220, 110)


def _cyber_nmap():
    return (10, 12, 18), [
        [('analyst@lab', G_), (':~$ ', W_), ('nmap -sV 198.51.100.23', W_)],
        [('Nmap scan report for 198.51.100.23', W_)],
        [('Host is up (0.0031s latency).', W_)],
        [('PORT     STATE SERVICE  VERSION', W_)],
        [('22/tcp   ', W_), ('open ', G_), (' ssh      OpenSSH 9.6p1', W_)],
        [('80/tcp   ', W_), ('open ', G_), (' http     nginx 1.24.0', W_)],
        [('443/tcp  ', W_), ('open ', G_), (' ssl/http nginx 1.24.0', W_)],
        [('8080/tcp ', W_), ('open ', G_), (' http     Apache Tomcat', W_)],
        [('Service detection performed.', D_)],
        [('Nmap done: 1 IP address (1 host up)', W_)],
        [('analyst@lab', G_), (':~$ ', W_), ('\u2588', W_)],
    ]


def _cyber_tcpdump():
    return (10, 12, 18), [
        [('root@lab', B_), (':~# ', W_), ('tcpdump -i eth0 -c 4 port 53', W_)],
        [('listening on eth0, link-type EN10MB', D_)],
        [('12:04:11.208 IP 203.0.113.40.51334 > 203.0.113.1.53:', W_)],
        [('   A? example.com. (29)', C_)],
        [('12:04:11.231 IP 203.0.113.1.53 > 203.0.113.40.51334:', W_)],
        [('   A 192.0.2.10 (45)', C_)],
        [('12:04:12.002 IP 203.0.113.40.40112 > 203.0.113.1.53:', W_)],
        [('   AAAA? example.org. (29)', C_)],
        [('4 packets captured', D_)],
    ]


def _cyber_ids():
    return (12, 10, 16), [
        [('analyst@lab', G_), (':~$ ', W_), ('tail -f /var/log/ids/fast.log', W_)],
        [('[**] ', Y_), ('ET SCAN Possible port scan', W_)],
        [('   192.0.2.77 -> 198.51.100.23:22', C_)],
        [('[**] ', Y_), ('ET POLICY Outbound DNS query', W_)],
        [('   203.0.113.40 -> 203.0.113.1:53', C_)],
        [('[**] ', Y_), ('ET INFO Login attempt', W_)],
        [('   192.0.2.77 -> 198.51.100.23:443', C_)],
        [('\u2588', W_)],
    ]


def _ai_llm():
    return (14, 11, 24), [
        [('dev@ai-lab', V_), (':~$ ', W_), ('ollama run gemma4:31b', W_)],
        [('>>> ', P_), ('Why run a language model locally?', W_)],
        [('Running a model locally keeps your data', C_)],
        [('on your own hardware and works without', C_)],
        [('a network connection.', C_)],
        [('>>> ', P_), ('/show info', W_)],
        [('    architecture      gemma4', D_)],
        [('    context length    16384', D_)],
        [('>>> ', P_), ('\u2588', W_)],
    ]


def _ai_stats():
    return (14, 11, 24), [
        [('dev@ai-lab', V_), (':~$ ', W_), ('ollama ps', W_)],
        [('NAME         SIZE    PROCESSOR', W_)],
        [('gemma4:31b   21 GB   ', W_), ('100% GPU', G_)],
        [('eval rate:            ', D_), ('41.7 tokens/s', V_)],
        [('dev@ai-lab', V_), (':~$ ', W_), ('\u2588', W_)],
    ]


KINDS = {'cyber': (_cyber_nmap, _cyber_tcpdump, _cyber_ids), 'ai_news': (_ai_llm, _ai_stats, _ai_llm)}


def _font(size):
    for p in FONT_PATHS:
        try:
            return ImageFont.truetype(p, size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def render_screen(kind, size):
    """A terminal screen image of size (w, h): ~11 lines of monospace text filling the width."""
    w, h = size
    bg, lines = kind()
    im = Image.new('RGB', (w, h), bg)
    d = ImageDraw.Draw(im)
    longest = max(sum(len(t) for t, _c in line) for line in lines if line) or 1
    fs = max(8, min(int(w / (longest * 0.62)), int(h / (len(lines) + 1.5))))
    font = _font(fs)
    y = int(fs * 0.6)
    for line in lines:
        x = int(fs * 0.6)
        for text, colour in line:
            d.text((x, y), text, fill=colour, font=font)
            x += int(d.textlength(text, font=font))
        y += int(fs * 1.25)
    return im


def green_mask(arr):
    r, g, b = arr[..., 0].astype(np.int16), arr[..., 1].astype(np.int16), arr[..., 2].astype(np.int16)
    return (g > 150) & (r < 120) & (b < 120) & (g - np.maximum(r, b) > 80)


def _components(mask, step=4):
    """Connected components of a boolean mask on a coarse grid (flood fill). [(coarse pixel coords)]."""
    h, w = mask.shape
    small = mask[:h - h % step, :w - w % step].reshape(h // step, step, w // step, step).mean(axis=(1, 3)) > 0.5
    seen = np.zeros_like(small, dtype=bool)
    out = []
    for y0, x0 in zip(*np.nonzero(small)):
        if seen[y0, x0]:
            continue
        stack, pix = [(y0, x0)], []
        seen[y0, x0] = True
        while stack:
            y, x = stack.pop()
            pix.append((y, x))
            for ny, nx in ((y - 1, x), (y + 1, x), (y, x - 1), (y, x + 1)):
                if 0 <= ny < small.shape[0] and 0 <= nx < small.shape[1] and small[ny, nx] and not seen[ny, nx]:
                    seen[ny, nx] = True
                    stack.append((ny, nx))
        out.append(np.array(pix) * step + step // 2)
    return out


def _quad(points):
    """Corner estimate: extreme points of x+y and x-y (TL, TR, BR, BL) in (x, y)."""
    ys, xs = points[:, 0], points[:, 1]
    s, d = xs + ys, xs - ys
    tl, br = points[np.argmin(s)], points[np.argmax(s)]
    tr, bl = points[np.argmax(d)], points[np.argmin(d)]
    return [(int(p[1]), int(p[0])) for p in (tl, tr, br, bl)]


def _area(q):
    x = [p[0] for p in q]
    y = [p[1] for p in q]
    return 0.5 * abs(sum(x[i] * y[(i + 1) % 4] - x[(i + 1) % 4] * y[i] for i in range(4)))


def _reliable(q):
    """A screen quad that can carry text: convex, four distinct corners, interior angles 35-145 degrees and opposite sides
    at least 35 % of each other (STYLE.md section 3: a screen whose sides are mostly hidden gets no text)."""
    import math
    pts = [np.array(p, dtype=float) for p in q]
    sides = [np.linalg.norm(pts[(i + 1) % 4] - pts[i]) for i in range(4)]
    if min(sides) < 8:
        return False
    if min(sides[0], sides[2]) < 0.35 * max(sides[0], sides[2]) or min(sides[1], sides[3]) < 0.35 * max(sides[1], sides[3]):
        return False
    sign = None
    for i in range(4):
        a, b, c = pts[i - 1], pts[i], pts[(i + 1) % 4]
        u, v = a - b, c - b
        cross = u[0] * v[1] - u[1] * v[0]
        if sign is None:
            sign = cross > 0
        elif (cross > 0) != sign or cross == 0:
            return False
        ang = math.degrees(math.acos(max(-1.0, min(1.0, float(u @ v) / (np.linalg.norm(u) * np.linalg.norm(v))))))
        if not 35 <= ang <= 145:
            return False
    return True


def _inside(pt, q):
    """Point in a convex quad (any orientation)."""
    x, y = pt
    signs = []
    for i in range(4):
        (x1, y1), (x2, y2) = q[i], q[(i + 1) % 4]
        signs.append((x2 - x1) * (y - y1) - (y2 - y1) * (x - x1) > 0)
    return all(signs) or not any(signs)


def _coeffs(dst, src):
    """PIL PERSPECTIVE coefficients mapping output (dst quad) to input (src quad)."""
    a, b = [], []
    for (x, y), (u, v) in zip(dst, src):
        a.append([x, y, 1, 0, 0, 0, -u * x, -u * y])
        a.append([0, 0, 0, x, y, 1, -v * x, -v * y])
        b += [u, v]
    return np.linalg.solve(np.array(a, dtype=float), np.array(b, dtype=float)).tolist()


def composite(image, style='cyber', seed=0):
    """Returns (image without any green, report[{quad, inserted | rejected}])."""
    im = image.convert('RGB')
    arr = np.asarray(im).copy()
    mask = green_mask(arr)
    total = mask.shape[0] * mask.shape[1]
    comps = sorted(_components(mask), key=len, reverse=True)
    kinds = KINDS.get(style, KINDS['cyber'])
    report, out, used, placed = [], im.copy(), 0, []
    for pts in comps:
        area = len(pts) * 16
        if area < MIN_AREA * total:
            continue
        q = _quad(pts)
        cx, cy = float(pts[:, 1].mean()), float(pts[:, 0].mean())
        if any(_inside((cx, cy), p) for p in placed):
            continue        # a green patch inside a screen already filled: the larger screen's paste covers it
        qa = _area(q)
        if used >= MAX_SCREENS or qa <= 0 or area / qa < MIN_FILL or not _reliable(q):
            report.append({'quad': q, 'rejected': 'hidden corners' if used < MAX_SCREENS else 'more than 4 screens'})
            continue
        xs, ys = [p[0] for p in q], [p[1] for p in q]
        bw, bh = max(xs) - min(xs), max(ys) - min(ys)
        kind = kinds[min(used, len(kinds) - 1)]
        scr = render_screen(kind, (max(64, bw * 2), max(36, bh * 2)))
        sw, sh = scr.size
        warped = scr.transform(out.size, Image.PERSPECTIVE, _coeffs(q, [(0, 0), (sw, 0), (sw, sh), (0, sh)]), Image.BICUBIC)
        region = Image.new('L', out.size, 0)
        ImageDraw.Draw(region).polygon(q, fill=255)
        region = region.filter(ImageFilter.MaxFilter(5))
        # glass: soft focus, faint glow and reflection of the scene light
        warped = warped.filter(ImageFilter.GaussianBlur(0.85))
        glow = warped.filter(ImageFilter.GaussianBlur(6))
        warped = Image.blend(warped, Image.composite(glow, warped, region), 0.15)
        tint = Image.new('RGB', out.size, (40, 30, 60))
        warped = Image.blend(warped, tint, 0.06)
        out.paste(warped, (0, 0), region)
        used += 1
        placed.append(q)
        report.append({'quad': q, 'inserted': kind.__name__.lstrip('_')})
    # every remaining green pixel (rejected panels, edges, small specks) becomes a dark panel
    res = np.asarray(out).copy()
    left = green_mask(res)
    if left.any():
        res[left] = PANEL
    return Image.fromarray(res), report
