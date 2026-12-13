"""Private local file boundary for the offline index checks."""
from __future__ import annotations

import fcntl
import os
import stat
from contextlib import ExitStack

from tools import shadow_index, shadow_stream


def _require(condition):
    if not condition:
        raise ValueError("review_input")


def _state(fd):
    info = os.fstat(fd)
    _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in (0o400, 0o600))
    _require(info.st_uid == os.geteuid() and info.st_nlink == 1 and info.st_size > 0)
    _require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns, info.st_mode


def _inputs(stack, fds):
    # Inspect both originals before duplicating either handle.
    before = tuple(_state(fd) for fd in fds)
    _require(before[0][:2] != before[1][:2])
    streams = tuple(stack.enter_context(os.fdopen(os.dup(fd), "rb")) for fd in fds)
    for source, stamp in zip(streams, before, strict=True):
        _require(_state(source.fileno()) == stamp and source.tell() == 0)
    return before, streams


def review(args, pins_fd, archive_fd):
    """Consume the two inherited files once. Never echo caller inputs."""
    if args not in (["verify-scan-index"], ["verify-run-index"]):
        return 2, '{"decision":"incomplete","reason":"review_mode"}'
    try:
        with ExitStack() as stack:
            before, streams = _inputs(stack, (pins_fd, archive_fd))
            if args == ["verify-run-index"]:
                _require(shadow_stream.review_run(*streams) is None)
            else:
                history = shadow_stream.review_scans(*streams)
                _require(type(history) is tuple and history)
                for ref in history:
                    _require(type(ref) is shadow_index.Reference and ref.refused is False)
            for source, stamp in zip(streams, before, strict=True):
                _require(source.tell() == stamp[2] and _state(source.fileno()) == stamp)
    except (OSError, ValueError, OverflowError, TypeError):
        return 2, '{"decision":"incomplete","reason":"index_refused"}'
    return 0, '{"decision":"incomplete","reason":"index_verified_only"}'
