"""Minimal RFB client for KasmVNC's traditional loopback VNC mode.

The trusted gateway supplies a dedicated KasmVNC endpoint whose RFB input is
disabled at the server, a VNC password, and a passive admission scope. This
adapter never sends keyboard, pointer, clipboard, or resize data. A VNC
"view-only" password alone is insufficient on pinned KasmVNC 1.5.2: its
security result is not applied to the connection's input rights. The trusted
launcher must verify the server flags and live absence of input separately.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


class PassiveDenied(Exception):
    """Sanitized connection, authentication, or binding failure."""


@dataclass(frozen=True)
class Display:
    width: int
    height: int
    name: str


@dataclass(frozen=True)
class Frame:
    display: Display
    sha256: str


_REQUIRED_FLAGS = frozenset(
    {
        "-noWebsocket",
        "-disableBasicAuth",
        "-localhost",
        "-AcceptPointerEvents=0",
        "-AcceptKeyEvents=0",
        "-AcceptCutText=0",
        "-AcceptSetDesktopSize=0",
    }
)


@dataclass(frozen=True)
class KasmServerBinding:
    """Identity of one pinned, input-disabled KasmVNC loopback listener."""

    pid: int
    port: int
    executable_sha256: str
    starttime: str
    listener_inode: str

    @classmethod
    def attest(
        cls, *, pid: int, port: int, executable_sha256: str
    ) -> KasmServerBinding:
        binding = cls(pid, port, executable_sha256, "", "")
        starttime, inode = binding._inspect()
        return cls(pid, port, executable_sha256, starttime, inode)

    def _inspect(self) -> tuple[str, str]:
        try:
            if (
                type(self.pid) is not int
                or self.pid < 1
                or type(self.port) is not int
                or not 1 <= self.port <= 65535
            ):
                raise ValueError
            if len(self.executable_sha256) != 64 or any(
                c not in "0123456789abcdef" for c in self.executable_sha256
            ):
                raise ValueError
            base = Path(f"/proc/{self.pid}")
            if os.stat(base / "ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                raise ValueError
            fields = (base / "stat").read_text().rsplit(") ", 1)[1].split()
            starttime = fields[19]
            cmd = (base / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            args = [part.decode("utf-8") for part in cmd]
            if not _REQUIRED_FLAGS.issubset(args):
                raise ValueError
            for flag in _REQUIRED_FLAGS:
                if "=" in flag:
                    key = flag.split("=", 1)[0]
                    if any(arg.startswith(key + "=") and arg != flag for arg in args):
                        raise ValueError
            if (
                "-rfbport" not in args
                or args[args.index("-rfbport") + 1] != str(self.port)
                or "-SecurityTypes" not in args
                or args[args.index("-SecurityTypes") + 1] != "VncAuth"
            ):
                raise ValueError
            with (base / "exe").open("rb") as executable:
                if (
                    hashlib.file_digest(executable, "sha256").hexdigest()
                    != self.executable_sha256
                ):
                    raise ValueError
            listeners = set()
            for line in Path("/proc/self/net/tcp").read_text().splitlines()[1:]:
                parts = line.split()
                if parts[1] == f"0100007F:{self.port:04X}" and parts[3] == "0A":
                    listeners.add(parts[9])
            owned = {
                os.readlink(fd)[8:-1]
                for fd in (base / "fd").iterdir()
                if os.readlink(fd).startswith("socket:[")
            }
            found = listeners & owned
            if len(found) != 1:
                raise ValueError
            return starttime, found.pop()
        except (OSError, ValueError, IndexError, UnicodeError):
            raise PassiveDenied("passive server binding denied") from None

    def verify(self) -> None:
        if self._inspect() != (self.starttime, self.listener_inode):
            raise PassiveDenied("passive server binding denied")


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
    result: bytes = cipher.update(challenge) + cipher.finalize()
    return result


class KasmVNCPassive:
    """Connect to one local read-only RFB endpoint; own and close its socket."""

    def __init__(
        self,
        *,
        port: int,
        password: bytes,
        server_binding: KasmServerBinding,
        timeout: float = 2.0,
    ):
        if type(port) is not int or not 1 <= port <= 65535:
            raise PassiveDenied("passive endpoint denied")
        if type(password) is not bytes or not 1 <= len(password) <= 8:
            raise PassiveDenied("passive credential denied")
        if type(timeout) not in (int, float) or not 0 < timeout <= 10:
            raise PassiveDenied("passive timeout denied")
        if type(server_binding) is not KasmServerBinding or server_binding.port != port:
            raise PassiveDenied("passive server policy denied")
        self._port, self._password, self._timeout = port, password, float(timeout)
        self._server_binding = server_binding
        self._stream: socket.socket | None = None

    def _connect(self) -> tuple[Display, int]:
        if self._stream is not None:
            raise PassiveDenied("passive session denied")
        self._server_binding.verify()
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
            bits_per_pixel = header[4]
            # ServerInit is exactly 24 bytes: width/height, 16-byte pixel
            # format, then the four-byte name length. The name follows it.
            name_len = struct.unpack(">I", header[20:24])[0]
            if (
                not 0 < width <= 16384
                or not 0 < height <= 16384
                or bits_per_pixel not in (8, 16, 32)
                or name_len > 256
            ):
                raise PassiveDenied("passive display denied")
            name = _read_exact(stream, name_len).decode("utf-8", errors="replace")
            self._stream = stream
            self._server_binding.verify()
            return Display(width, height, name), bits_per_pixel // 8
        except (OSError, ValueError, ImportError):
            raise PassiveDenied("passive connection denied") from None
        finally:
            if self._stream is None and stream is not None:
                stream.close()

    def connect(
        self, *, view_scope: Callable[[], AbstractContextManager[bool]]
    ) -> Display:
        """Read display metadata and close before passive authority is released."""
        with view_scope() as admitted:
            if admitted is not True:
                raise PassiveDenied("passive admission denied")
            try:
                display, _ = self._connect()
                self._server_binding.verify()
                return display
            finally:
                self.close()

    def snapshot(
        self, *, view_scope: Callable[[], AbstractContextManager[bool]]
    ) -> Frame:
        """Read one bounded raw framebuffer update without sending input events."""
        with view_scope() as admitted:
            if admitted is not True:
                raise PassiveDenied("passive admission denied")
            try:
                display, pixel_bytes = self._connect()
                stream = self._stream
                assert stream is not None
                if display.width * display.height * pixel_bytes > 16 * 1024 * 1024:
                    raise PassiveDenied("passive frame denied")
                stream.sendall(struct.pack(">BBHi", 2, 0, 1, 0))  # Raw encoding only.
                stream.sendall(
                    struct.pack(">BBHHHH", 3, 0, 0, 0, display.width, display.height)
                )
                update = _read_exact(stream, 4)
                rectangles = struct.unpack(">H", update[2:])[0]
                if update[:2] != b"\0\0" or not 1 <= rectangles <= 32:
                    raise PassiveDenied("passive frame denied")
                pixels = bytearray(display.width * display.height * pixel_bytes)
                covered = bytearray(display.width * display.height)
                covered_count = 0
                total = 0
                for _ in range(rectangles):
                    header = _read_exact(stream, 12)
                    x, y, width, height, encoding = struct.unpack(">HHHHi", header)
                    length = width * height * pixel_bytes
                    total += length
                    if (
                        encoding != 0
                        or not width
                        or not height
                        or x + width > display.width
                        or y + height > display.height
                        or total > 16 * 1024 * 1024
                    ):
                        raise PassiveDenied("passive frame denied")
                    rectangle = bytearray()
                    while length:
                        part = _read_exact(stream, min(length, 4096))
                        rectangle.extend(part)
                        length -= len(part)
                    for row in range(height):
                        pixel_start = (y + row) * display.width + x
                        pixel_end = pixel_start + width
                        if any(covered[pixel_start:pixel_end]):
                            raise PassiveDenied("passive frame denied")
                        covered[pixel_start:pixel_end] = b"\x01" * width
                        byte_start = pixel_start * pixel_bytes
                        source_start = row * width * pixel_bytes
                        pixels[byte_start : byte_start + width * pixel_bytes] = (
                            rectangle[source_start : source_start + width * pixel_bytes]
                        )
                    covered_count += width * height
                if covered_count != display.width * display.height:
                    raise PassiveDenied("passive frame denied")
                self._server_binding.verify()
                return Frame(display, hashlib.sha256(pixels).hexdigest())
            except OSError:
                raise PassiveDenied("passive frame denied") from None
            finally:
                self.close()

    def close(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            stream.close()
