"""Explicit, single-worker provider for the Linux WeCom Finance C SDK.

Importing this module never opens files, loads the vendor SDK or makes calls.
The enterprise host supplies authorization, key versions and secret resolution.
"""
import base64
import ctypes as C
import hashlib
import os
import stat
import subprocess
import sys
from pathlib import Path

from archive import Invalid, file_sha, number, parse, require, token


def _checked(path, private=False):
    path = Path(path)
    require(path.is_absolute(), 'ABSOLUTE_PATH_REQUIRED')
    mode = path.lstat()
    require(stat.S_ISREG(mode.st_mode) and mode.st_uid in (0, os.geteuid())
            and not mode.st_mode & (0o077 if private else 0o022), 'FILE_PERMISSIONS')
    return str(path)


def _load(path, major):
    require(sys.platform.startswith('linux'), 'LINUX_HOST_REQUIRED')
    import resource
    require(resource.getrlimit(resource.RLIMIT_CORE)[0] == 0, 'DISABLE_CORE_DUMPS')
    ptr, text, integer = C.c_void_p, C.c_char_p, C.c_int
    length = C.c_uint64 if major == 4 else integer
    # Keep binary media as (void *, length). A C string would truncate at NUL.
    signatures = {
        'NewSdk': (ptr, []),
        'DestroySdk': (None, [ptr]),
        'Init': (integer, [ptr, text, text] + ([text] if major == 4 else [])),
        'NewSlice': (ptr, []),
        'FreeSlice': (None, [ptr]),
        'GetContentFromSlice': (ptr, [ptr]),
        'GetSliceLen': (integer, [ptr]),
        'GetChatData': (integer, [ptr, C.c_ulonglong, C.c_uint, text, text, integer, ptr]),
        'DecryptData': (integer, [text, text, ptr]),
        'NewMediaData': (ptr, []),
        'FreeMediaData': (None, [ptr]),
        'GetMediaData': (integer, [ptr, text, text, text, text, integer, ptr]),
        'GetOutIndexBuf': (ptr, [ptr]),
        'GetIndexLen': (length, [ptr]),
        'GetData': (ptr, [ptr]),
        'GetDataLen': (length, [ptr]),
        'IsMediaDataFinish': (integer, [ptr]),
    }
    # Prefer the SDK's own crypto symbols on glibc.
    lib = C.CDLL(_checked(path), mode=os.RTLD_LOCAL | getattr(os, 'RTLD_DEEPBIND', 0))
    for name, (result, args) in signatures.items():
        func = getattr(lib, name)
        func.restype, func.argtypes = result, args
    return lib


def _unwrap(path, encrypted):
    try:
        raw = base64.b64decode(encrypted, validate=True)
        require(0 < len(raw) <= 8192, 'KEY_LENGTH')
        proc = subprocess.run(
            ['/usr/bin/openssl', 'pkeyutl', '-decrypt', '-inkey', _checked(path, private=True),
             '-passin', 'pass:', '-pkeyopt', 'rsa_padding_mode:pkcs1'],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, timeout=10)
        require(proc.returncode == 0 and proc.stdout and b'\0' not in proc.stdout, 'KEY_DATA')
        return proc.stdout
    except Exception:
        raise Invalid('KEY_DECRYPT_FAILED') from None


class OfficialProvider:
    """Use only as a context manager inside a trusted, isolated worker."""

    def __init__(self, corp, scope, *, sdk_path, sdk_major, resolve_secret, key_versions,
                 authorize, permitted, cert_path=''):
        require(token(corp) and token(scope) and all(map(callable, (resolve_secret, authorize, permitted))),
                'PROVIDER_BINDING')
        require(number(sdk_major) and sdk_major in (3, 4), 'SDK_MAJOR')
        require(cert_path == '' or (sdk_major == 4 and isinstance(cert_path, (str, Path))), 'SDK_CERT')
        require(isinstance(key_versions, dict) and key_versions and
                all(number(v) and v < 2**32 for v in key_versions), 'KEY_VERSIONS')
        self.corp, self.scope, self._path = corp, scope, sdk_path
        self._binding = (corp, scope)
        self._major, self._cert = sdk_major, cert_path
        self._secret, self._keys = resolve_secret, dict(key_versions)
        self._authorize, self._permitted = authorize, permitted
        self._handle = self._receipt = None

    def _check_scope(self):
        require((self.corp, self.scope) == self._binding, 'SCOPE_UNCERTAIN')
        try:
            allowed = self._authorize(self.corp, self.scope)
        except Exception:
            raise Invalid('SCOPE_UNCERTAIN') from None
        require(allowed is True, 'SCOPE_UNCERTAIN')

    def __enter__(self):
        require(not self._handle, 'ALREADY_OPEN')
        self._check_scope()
        try:
            cert = _checked(self._cert).encode() if self._cert else b''
            for path in self._keys.values():
                _checked(path, private=True)
            self._lib = _load(self._path, self._major)
            try:
                secret = self._secret(self.corp)
            except Exception:
                raise Invalid('SECRET_UNAVAILABLE') from None
            require(token(secret), 'SECRET_UNAVAILABLE')
            self._handle = self._lib.NewSdk()
            require(self._handle, 'SDK_NEW_FAILED')
            extra = (cert,) if self._major == 4 else ()
            rc = self._lib.Init(self._handle, self.corp.encode(), secret.encode(), *extra)
            require(rc == 0, 'SDK_INIT_{}'.format(rc))
            return self
        except Invalid:
            self.close()
            raise
        except Exception:
            self.close()
            raise Invalid('SDK_OPEN_FAILED') from None

    def close(self):
        if self._handle:
            self._lib.DestroySdk(self._handle)
        self._handle = self._receipt = None

    def __exit__(self, *exc):
        self.close()

    def recheck(self):
        require(self._handle, 'PROVIDER_CLOSED')
        self._check_scope()
        return True

    def _slice(self, operation):
        s = self._lib.NewSlice()
        require(s, 'SDK_NEW_SLICE')
        try:
            rc = operation(s)
            require(rc == 0, 'SDK_CALL_{}'.format(rc))
            n = self._lib.GetSliceLen(s)
            p = self._lib.GetContentFromSlice(s)
            require(p and 0 < n <= 64 * 1024**2, 'SDK_SLICE_SIZE')
            try:
                result = parse(C.string_at(p, n).rstrip(b'\0'))
            except Exception:
                raise Invalid('SDK_INVALID_JSON') from None
            require(isinstance(result, dict), 'SDK_OBJECT')
            return result
        finally:
            self._lib.FreeSlice(s)

    def page(self, after, limit):
        self.recheck()
        require(number(after) and number(limit) and 1 <= limit <= 1000, 'PAGE_LIMIT')
        data = self._slice(lambda s: self._lib.GetChatData(self._handle, after, limit, b'', b'', 30, s))
        require(number(data.get('errcode')) and data['errcode'] == 0, 'SDK_PAGE_ERROR')
        rows = data.get('chatdata')
        require(isinstance(rows, list) and len(rows) <= limit and
                all(isinstance(row, dict) for row in rows), 'PAGE_SCHEMA')
        return rows

    def decrypt(self, envelope):
        self.recheck()
        version = envelope.get('publickey_ver')
        require(number(version) and version in self._keys, 'MISSING_KEY_VERSION')
        key, cipher = envelope.get('encrypt_random_key'), envelope.get('encrypt_chat_msg')
        require(token(key) and len(key) <= 16384 and token(cipher), 'DECRYPT_SCHEMA')
        plain = _unwrap(self._keys[version], key)
        message = self._slice(lambda s: self._lib.DecryptData(plain, cipher.encode(), s))
        require(token(message.get('msgid')) and message['msgid'] == envelope.get('msgid'), 'IDENTITY')
        return message

    def permitted(self, message):
        self.recheck()
        try:
            allowed = self._permitted(message)
        except Exception:
            raise Invalid('SCOPE_UNCERTAIN') from None
        require(type(allowed) is bool, 'SCOPE_UNCERTAIN')
        return allowed

    def _fragment(self, fid, index):
        self.recheck()
        m = self._lib.NewMediaData()
        require(m, 'SDK_MEDIA_ALLOC')
        try:
            rc = self._lib.GetMediaData(self._handle, index, fid, b'', b'', 30, m)
            require(rc == 0, 'SDK_MEDIA_{}'.format(rc))
            n = self._lib.GetDataLen(m)
            p = self._lib.GetData(m)
            done = self._lib.IsMediaDataFinish(m)
            require(0 <= n <= 32 * 1024**2 and (not n or p), 'SDK_MEDIA_SIZE')
            require(done in (0, 1), 'SDK_MEDIA_FLAG')
            cursor = b''
            if not done:
                size, buf = self._lib.GetIndexLen(m), self._lib.GetOutIndexBuf(m)
                require(buf and 0 < size <= 16384, 'MEDIA_NO_PROGRESS')
                cursor = C.string_at(buf, size).rstrip(b'\0')
                require(b'\0' not in cursor, 'MEDIA_NO_PROGRESS')
            return C.string_at(p, n) if n else b'', cursor, done
        finally:
            self._lib.FreeMediaData(m)

    def chunks(self, fid):
        self._receipt = None
        require(token(fid), 'MEDIA_ID')
        cursor, seen, sha = b'', set(), hashlib.sha256()
        for _ in range(4096):
            chunk, cursor, done = self._fragment(fid.encode(), cursor)
            if not done:
                require(chunk and cursor and len(cursor) <= 16384 and cursor not in seen,
                        'MEDIA_NO_PROGRESS')
                seen.add(cursor)
            if chunk:
                sha.update(chunk)
                yield chunk
            if done:
                self._receipt = (fid, sha.hexdigest())
                return
        raise Invalid('MEDIA_NO_PROGRESS')

    def verify(self, fid, path):
        self.recheck()
        receipt, self._receipt = self._receipt, None
        return bool(receipt and receipt[0] == fid and not path.is_symlink() and path.is_file()
                    and path.stat().st_size and file_sha(path) == receipt[1])
