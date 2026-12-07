"""Minimal RFB client for KasmVNC's traditional loopback VNC mode.

The trusted gateway supplies a read-only VNC password and a passive admission
scope. This adapter never sends keyboard, pointer, clipboard, or resize data.
Server-side rights and live absence of input still require conformance proof.
"""

from __future__ import annotations

import socket
import struct
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Callable


class PassiveDenied(Exception):
    """Sanitized connection, authentication, or binding failure."""


@dataclass(frozen=True)
class Display:
    width: int
    height: int
    name: str


def _read_exact(stream: socket.socket, size: int) -> bytes:
    if not 0 <= size <= 4096:
        raise PassiveDenied("passive protocol denied")
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise PassiveDenied("passive protocol denied")
        result.extend(part)
    return bytes(result)


def _vnc_response(challenge: bytes, password: bytes) -> bytes:
    # RFB VNC auth uses DES with each password byte's bits reversed. TripleDES
    # with the same key repeated three times is the equivalent EDE operation.
    from cryptography.hazmat.decrepit.ciphers import algorithms
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    key = bytes(int(f"{value:08b}"[::-1], 2) for value in password[:8].ljust(8, b"\0"))
    cipher = Cipher(algorithms.TripleDES(key * 3), modes.ECB()).encryptor()
    return cipher.update(challenge) + cipher.finalize()


class KasmVNCPassive:
    """Connect to one local read-only RFB endpoint; own and close its socket."""

    def __init__(self, *, port: int, password: bytes, timeout: float = 2.0):
        if type(port) is not int or not 1 <= port <= 65535:
            raise PassiveDenied("passive endpoint denied")
        if type(password) is not bytes or not 1 <= len(password) <= 8:
            raise PassiveDenied("passive credential denied")
        if type(timeout) not in (int, float) or not 0 < timeout <= 10:
            raise PassiveDenied("passive timeout denied")
        self._port, self._password, self._timeout = port, password, float(timeout)
        self._stream: socket.socket | None = None

    def connect(self, *, view_scope: Callable[[], AbstractContextManager[bool]]) -> Display:
        if self._stream is not None:
            raise PassiveDenied("passive session denied")
        with view_scope() as admitted:
            if admitted is not True:
                raise PassiveDenied("passive admission denied")
            stream = None
            try:
                stream = socket.create_connection(("127.0.0.1", self._port), self._timeout)
                stream.settimeout(self._timeout)
                if _read_exact(stream, 12) != b"RFB 003.008\n":
                    raise PassiveDenied("passive protocol denied")
                stream.sendall(b"RFB 003.008\n")
                count = _read_exact(stream, 1)[0]
                if count == 0 or count > 64 or 2 not in _read_exact(stream, count):
                    raise PassiveDenied("passive security denied")
                stream.sendall(b"\x02")  # VNC challenge authentication only.
                challenge = _read_exact(stream, 16)
                stream.sendall(_vnc_response(challenge, self._password))
                if _read_exact(stream, 4) != b"\0\0\0\0":
                    raise PassiveDenied("passive security denied")
                stream.sendall(b"\x01")  # Shared ClientInit; never evict others.
                header = _read_exact(stream, 24)
                width, height = struct.unpack(">HH", header[:4])
                name_len = struct.unpack(">I", _read_exact(stream, 4))[0]
                if not 0 < width <= 16384 or not 0 < height <= 16384 or name_len > 256:
                    raise PassiveDenied("passive display denied")
                name = _read_exact(stream, name_len).decode("utf-8", errors="replace")
                self._stream = stream
                return Display(width, height, name)
            except (OSError, ValueError, ImportError):
                raise PassiveDenied("passive connection denied") from None
            finally:
                if self._stream is None and stream is not None:
                    stream.close()

    def close(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            stream.close()
