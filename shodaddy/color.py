from __future__ import annotations

import sys

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_MAGENTA = "\033[35m"
_CYAN = "\033[36m"


def _wrap(code: str, s: str, stream: object | None = None) -> str:
    if stream is None:
        stream = sys.stderr
    if not hasattr(stream, "isatty") or not stream.isatty():
        return s
    return f"{code}{s}{_RESET}"


def dim(s: str, stream: object | None = None) -> str:
    return _wrap(_DIM, s, stream)

def bold(s: str, stream: object | None = None) -> str:
    return _wrap(_BOLD, s, stream)

def red(s: str, stream: object | None = None) -> str:
    return _wrap(_RED, s, stream)

def green(s: str, stream: object | None = None) -> str:
    return _wrap(_GREEN, s, stream)

def yellow(s: str, stream: object | None = None) -> str:
    return _wrap(_YELLOW, s, stream)

def blue(s: str, stream: object | None = None) -> str:
    return _wrap(_BLUE, s, stream)

def magenta(s: str, stream: object | None = None) -> str:
    return _wrap(_MAGENTA, s, stream)

def cyan(s: str, stream: object | None = None) -> str:
    return _wrap(_CYAN, s, stream)

def bred(s: str, stream: object | None = None) -> str:
    return _wrap(f"{_BOLD}{_RED}", s, stream)

def bgreen(s: str, stream: object | None = None) -> str:
    return _wrap(f"{_BOLD}{_GREEN}", s, stream)

def byellow(s: str, stream: object | None = None) -> str:
    return _wrap(f"{_BOLD}{_YELLOW}", s, stream)

def bcyan(s: str, stream: object | None = None) -> str:
    return _wrap(f"{_BOLD}{_CYAN}", s, stream)

def bmagenta(s: str, stream: object | None = None) -> str:
    return _wrap(f"{_BOLD}{_MAGENTA}", s, stream)
