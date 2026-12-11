"""Credentials, read from files that the manifest names.

A credential is read into memory and wrapped so that printing, logging or
formatting it shows nothing. It is used only as a header value or a
constant-time comparison. A file that another user owns, that others can
read, that is not a regular file, or that holds anything but one line of
printable ASCII is refused, and no error message carries file content.
"""
from __future__ import annotations

import hmac
import os
import stat

MAX_CREDENTIAL_BYTES = 8192


class CredentialError(Exception):
    pass


class Secret:
    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def matches(self, offered: str | None) -> bool:
        if offered is None:
            return False
        return hmac.compare_digest(offered.encode("utf-8", "surrogateescape"), self._value.encode())

    def same_as(self, other: "Secret") -> bool:
        return hmac.compare_digest(self._value.encode(), other._value.encode())

    def __repr__(self) -> str:
        return "Secret(<hidden>)"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("a Secret is not serializable")


def _owner_only(path: str, descriptor: int):
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode):
        raise CredentialError(f"{path}: not a regular file")
    if info.st_uid != os.getuid():
        raise CredentialError(f"{path}: owned by another user")
    if info.st_mode & 0o077:
        raise CredentialError(f"{path}: readable or writable by group or others (want mode 0600 or 0400)")
    return info


def _open(path: str) -> int:
    try:
        return os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError as error:
        raise CredentialError(f"{path}: cannot open ({error.strerror})") from None


def check_owner_only(path: str):
    """Refuses a file another user owns or that others may read, such as a
    TLS private key, without reading it."""
    descriptor = _open(path)
    try:
        _owner_only(path, descriptor)
    finally:
        os.close(descriptor)


def read_secret(path: str) -> Secret:
    descriptor = _open(path)
    try:
        info = _owner_only(path, descriptor)
        if info.st_size > MAX_CREDENTIAL_BYTES:
            raise CredentialError(f"{path}: larger than {MAX_CREDENTIAL_BYTES} bytes")
        raw = os.read(descriptor, MAX_CREDENTIAL_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    if not text or any(not "!" <= character <= "~" for character in text):
        raise CredentialError(f"{path}: expected one line of printable ASCII")
    return Secret(text)
