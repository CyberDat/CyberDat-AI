"""Secrets: Windows Credential Manager and DPAPI user-scope encryption.

The configuration holds only the names (targets) of the generic credentials. The VPS credentials (worker token, Basic)
are created by the owner with cmdkey and only read here. The one value this code may write is the local step-API
secret (stepapi.py), on the owner's explicit `step-secret` command; it never leaves this PC except into n8n by paste.
Secret values never enter logs, exceptions, repr() or files.
"""
import ctypes
import os
import sys


class VaultError(Exception):
    """Carries a fixed code only; never a secret or a raw OS message with user data."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Secret:
    __slots__ = ('_value',)

    def __init__(self, value):
        self._value = value

    def reveal(self):
        return self._value

    def __repr__(self):
        return '<secret redacted>'

    __str__ = __repr__


class MemoryVault:
    """Test double: same interface as WindowsVault."""

    def __init__(self, entries):
        self.entries = dict(entries)

    def read(self, target):
        if target not in self.entries:
            raise VaultError('CREDENTIAL_NOT_FOUND')
        user, secret = self.entries[target]
        return user, Secret(secret)

    def write(self, target, user, secret):
        self.entries[target] = (user, secret.reveal())

    def delete(self, target):
        self.entries.pop(target, None)


if sys.platform == 'win32':
    from ctypes import wintypes

    class _FILETIME(ctypes.Structure):
        _fields_ = [('lo', wintypes.DWORD), ('hi', wintypes.DWORD)]

    class _CREDENTIALW(ctypes.Structure):
        _fields_ = [('Flags', wintypes.DWORD), ('Type', wintypes.DWORD), ('TargetName', wintypes.LPWSTR),
                    ('Comment', wintypes.LPWSTR), ('LastWritten', _FILETIME), ('CredentialBlobSize', wintypes.DWORD),
                    ('CredentialBlob', ctypes.POINTER(ctypes.c_ubyte)), ('Persist', wintypes.DWORD),
                    ('AttributeCount', wintypes.DWORD), ('Attributes', ctypes.c_void_p), ('TargetAlias', wintypes.LPWSTR),
                    ('UserName', wintypes.LPWSTR)]

    class _BLOB(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]

    _advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    _crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    _kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    _advapi.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
    _advapi.CredReadW.restype = wintypes.BOOL
    _advapi.CredFree.argtypes = [ctypes.c_void_p]
    _advapi.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
    _advapi.CredWriteW.restype = wintypes.BOOL
    _advapi.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    _advapi.CredDeleteW.restype = wintypes.BOOL
    _crypt.CryptProtectData.argtypes = [ctypes.POINTER(_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
    _crypt.CryptProtectData.restype = wintypes.BOOL
    _crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
    _crypt.CryptUnprotectData.restype = wintypes.BOOL
    _kernel.LocalFree.argtypes = [ctypes.c_void_p]
    _CRED_TYPE_GENERIC = 1
    _UI_FORBIDDEN = 0x1

    class WindowsVault:
        def read(self, target):
            p = ctypes.POINTER(_CREDENTIALW)()
            if not _advapi.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(p)):
                err = ctypes.get_last_error()
                raise VaultError('CREDENTIAL_NOT_FOUND' if err == 1168 else 'CREDENTIAL_READ_FAILED')
            try:
                c = p.contents
                raw = bytes(c.CredentialBlob[:c.CredentialBlobSize]) if c.CredentialBlobSize else b''
                user = c.UserName or ''
            finally:
                _advapi.CredFree(p)
            try:
                value = raw.decode('utf-16-le') if len(raw) % 2 == 0 else raw.decode('utf-8')
            except UnicodeDecodeError:
                raise VaultError('CREDENTIAL_FORMAT')
            return user, Secret(value)

        def write(self, target, user, secret):
            """Generic credential, persisted for the local machine/user (CRED_PERSIST_LOCAL_MACHINE)."""
            blob = secret.reveal().encode('utf-16-le')
            buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
            c = _CREDENTIALW()
            c.Type = _CRED_TYPE_GENERIC
            c.TargetName = target
            c.UserName = user
            c.CredentialBlobSize = len(blob)
            c.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
            c.Persist = 2
            if not _advapi.CredWriteW(ctypes.byref(c), 0):
                raise VaultError('CREDENTIAL_WRITE_FAILED')

        def delete(self, target):
            if not _advapi.CredDeleteW(target, _CRED_TYPE_GENERIC, 0):
                if ctypes.get_last_error() != 1168:
                    raise VaultError('CREDENTIAL_DELETE_FAILED')

    def _blob(data):
        buf = ctypes.create_string_buffer(data, len(data))
        return _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf

    def dpapi_protect(data, entropy):
        src, _k1 = _blob(data)
        ent, _k2 = _blob(entropy)
        out = _BLOB()
        if not _crypt.CryptProtectData(ctypes.byref(src), 'cyberdat-c2', ctypes.byref(ent), None, None, _UI_FORBIDDEN, ctypes.byref(out)):
            raise VaultError('DPAPI_PROTECT_FAILED')
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel.LocalFree(out.pbData)

    def dpapi_unprotect(data, entropy):
        src, _k1 = _blob(data)
        ent, _k2 = _blob(entropy)
        out = _BLOB()
        if not _crypt.CryptUnprotectData(ctypes.byref(src), None, ctypes.byref(ent), None, None, _UI_FORBIDDEN, ctypes.byref(out)):
            raise VaultError('DPAPI_UNPROTECT_FAILED')
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel.LocalFree(out.pbData)
else:  # pragma: no cover - the worker runs on Windows only; storage refuses to start elsewhere
    class WindowsVault:
        def read(self, target):
            raise VaultError('VAULT_UNAVAILABLE')

    def dpapi_protect(data, entropy):
        raise VaultError('DPAPI_UNAVAILABLE')

    def dpapi_unprotect(data, entropy):
        raise VaultError('DPAPI_UNAVAILABLE')


def is_windows():
    return os.name == 'nt'
