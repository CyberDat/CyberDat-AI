"""Strict JSON parsing (PROTOCOL-v2 section 1) and RFC 8785 JCS hashing (section 2)."""
import hashlib
import json
import math

MAX_DEPTH = 32


class JSONRejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise JSONRejected('INVALID_JSON')
        out[key] = value
    return out


def _no_constant(_name):
    raise JSONRejected('INVALID_JSON')


def _check(value, depth):
    if depth > MAX_DEPTH:
        raise JSONRejected('INVALID_JSON')
    if isinstance(value, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise JSONRejected('INVALID_JSON')
    elif isinstance(value, dict):
        for k, v in value.items():
            _check(k, depth + 1)
            _check(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _check(v, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise JSONRejected('INVALID_JSON')


def loads_strict(raw, limit=None):
    """UTF-8, no BOM, no duplicate names, no NaN/Infinity, no unpaired surrogates, depth <= 32."""
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if limit is not None and len(raw) > limit:
        raise JSONRejected('REQUEST_TOO_LARGE')
    if raw.startswith(b'\xef\xbb\xbf'):
        raise JSONRejected('INVALID_JSON')
    try:
        text = raw.decode('utf-8', errors='strict')
    except UnicodeDecodeError:
        raise JSONRejected('INVALID_JSON')
    # cheap structural depth check before building objects
    depth = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in '[{':
            depth += 1
            best = max(best, depth)
            if best > MAX_DEPTH:
                raise JSONRejected('INVALID_JSON')
        elif ch in ']}':
            depth -= 1
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except JSONRejected:
        raise
    except (ValueError, RecursionError):
        raise JSONRejected('INVALID_JSON')
    _check(value, 1)
    return value


def _jcs_string(s):
    out = ['"']
    for c in s:
        o = ord(c)
        if c == '"':
            out.append('\\"')
        elif c == '\\':
            out.append('\\\\')
        elif c == '\b':
            out.append('\\b')
        elif c == '\f':
            out.append('\\f')
        elif c == '\n':
            out.append('\\n')
        elif c == '\r':
            out.append('\\r')
        elif c == '\t':
            out.append('\\t')
        elif o < 0x20:
            out.append('\\u%04x' % o)
        else:
            out.append(c)
    out.append('"')
    return ''.join(out)


def _jcs_number(n):
    if isinstance(n, bool):
        raise TypeError('bool')
    if isinstance(n, int):
        if abs(n) > 9007199254740991:
            raise JSONRejected('INVALID_JSON')
        return str(n)
    if not math.isfinite(n):
        raise JSONRejected('INVALID_JSON')
    if n == 0:
        return '0'
    if n.is_integer() and abs(n) < 1e21:
        return str(int(n))
    r = repr(n)
    if 'e' in r or 'E' in r:
        mant, exp = r.lower().split('e')
        e = int(exp)
        if -7 < e < 21:
            return format(n, 'f').rstrip('0').rstrip('.')
        return mant + 'e' + ('+' if e > 0 else '-') + str(abs(e))
    return r


def jcs(value):
    """RFC 8785 canonical form as str (keys sorted by UTF-16 code units, arrays unchanged, no Unicode normalization)."""
    if value is None:
        return 'null'
    if value is True:
        return 'true'
    if value is False:
        return 'false'
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, list):
        return '[' + ','.join(jcs(v) for v in value) + ']'
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode('utf-16-be'))
        return '{' + ','.join(_jcs_string(k) + ':' + jcs(value[k]) for k in keys) + '}'
    raise TypeError(type(value).__name__)


def jcs_bytes(value):
    return jcs(value).encode('utf-8')


def sha256_jcs(value):
    return hashlib.sha256(jcs_bytes(value)).hexdigest()


def dumps_wire(value):
    """Compact UTF-8 body for the wire (not required to be JCS, but deterministic)."""
    return jcs_bytes(value)
