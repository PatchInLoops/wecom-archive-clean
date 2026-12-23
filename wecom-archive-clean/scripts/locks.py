"""Nonblocking local locks. Leave the empty file in place to keep one lock identity."""
import os
import stat
from contextlib import contextmanager

from archive import Invalid, require


def _acquire(fd, reader):
    if os.name == 'nt':
        import msvcrt
        # Windows can lock a range past EOF. A newly opened file starts at offset zero.
        msvcrt.locking(fd, msvcrt.LK_NBRLCK if reader else msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        mode = fcntl.LOCK_SH if reader else fcntl.LOCK_EX
        fcntl.flock(fd, mode | fcntl.LOCK_NB)


@contextmanager
def exclusive(path, code, *, reader=False):
    """Fail closed on legacy markers, foreign files, contention or unsupported storage.

    Writers take an exclusive OS lock. Reviewers open an existing lock read-only.
    No pid checks, stale timeouts or unlinking. Closing the descriptor releases ownership.
    """
    guard = path.with_name(path.name + '.lock')
    fd = None
    try:
        try:
            require(not os.path.lexists(path) and not path.parent.is_symlink(), code)
            if os.path.lexists(guard):
                require(stat.S_ISREG(guard.lstat().st_mode), code)
            flags = os.O_RDONLY if reader else os.O_RDWR | os.O_CREAT
            flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            fd = os.open(guard, flags, 0o600)
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 0, code)
            if os.name == 'posix':
                require(info.st_uid == os.getuid() and not info.st_mode & 0o077, code)
            _acquire(fd, reader)
            require(os.path.samestat(info, guard.lstat()) and not os.path.lexists(path), code)
        except OSError as exc:
            raise Invalid(code) from exc
        yield guard
    finally:
        if fd is not None:
            os.close(fd)
