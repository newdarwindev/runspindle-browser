from __future__ import annotations

import hashlib
import socketserver
import struct
import threading
import unittest
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from typing import cast
from unittest.mock import patch

from browser_runtime.kasmvnc_native import (
    KasmServerBinding,
    KasmVNCPassive,
    PassiveDenied,
    _vnc_response,
)

CHALLENGE = bytes(range(16))


class RFBFixture(socketserver.BaseRequestHandler):
    observed: list[bytes] = []
    finished = threading.Event()
    security = b"\x01\x02"
    success = True
    frame = False
    partial_frame = False
    split_frame = False
    overlap_frame = False

    def handle(self) -> None:
        self.request.settimeout(2)
        self.request.sendall(b"RFB 003.008\n")
        banner = self.request.recv(12)
        self.observed.append(banner)
        self.request.sendall(self.security)
        if self.security != b"\x01\x02":
            return
        chosen = self.request.recv(1)
        self.observed.append(chosen)
        self.request.sendall(CHALLENGE)
        self.observed.append(self.request.recv(16))
        self.request.sendall(b"\0\0\0\0" if self.success else b"\0\0\0\x01")
        if not self.success:
            return
        self.observed.append(self.request.recv(1))
        width, height = (
            (
                2
                if self.partial_frame or self.split_frame or self.overlap_frame
                else 1,
                1,
            )
            if self.frame
            else (800, 600)
        )
        server_init = (
            struct.pack(">HH", width, height)
            + b"\x20"
            + b"\0" * 15
            + struct.pack(">I", 7)
        )
        self.request.sendall(server_init + b"fixture")
        if self.frame:

            def receive(size: int) -> bytes:
                result = b""
                while len(result) < size:
                    result += self.request.recv(size - len(result))
                return result

            self.observed.append(receive(8))
            self.observed.append(receive(10))
            rectangles = [struct.pack(">HHHHi", 0, 0, 1, 1, 0) + b"\x01\x02\x03\x04"]
            if self.split_frame or self.overlap_frame:
                x = 0 if self.overlap_frame else 1
                rectangles.append(
                    struct.pack(">HHHHi", x, 0, 1, 1, 0) + b"\x05\x06\x07\x08"
                )
            self.request.sendall(
                b"\0\0" + struct.pack(">H", len(rectangles)) + b"".join(rectangles)
            )
        try:
            self.request.settimeout(0.2)
            extra = self.request.recv(64)
        except TimeoutError:
            extra = b""
        self.observed.append(extra)
        self.finished.set()


class RFBServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class PassiveTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        RFBFixture.observed = []
        RFBFixture.finished = threading.Event()
        RFBFixture.security = b"\x01\x02"
        RFBFixture.success = True
        RFBFixture.frame = False
        RFBFixture.partial_frame = False
        RFBFixture.split_frame = False
        RFBFixture.overlap_frame = False
        self.server = RFBServer(("127.0.0.1", 0), RFBFixture)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.binding = KasmServerBinding(
            1, self.server.server_address[1], "0" * 64, "fixture", "fixture"
        )
        self.verifier = patch.object(KasmServerBinding, "verify")
        self.verifier.start()
        self.client = KasmVNCPassive(
            port=self.server.server_address[1],
            password=b"viewonly",
            server_binding=self.binding,
        )

    def tearDown(self) -> None:
        self.client.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.verifier.stop()

    def test_vnc_auth_shared_display_and_no_input_bytes(self) -> None:
        display = self.client.connect(view_scope=lambda: nullcontext(True))
        self.assertEqual(
            (display.width, display.height, display.name), (800, 600, "fixture")
        )
        self.client.close()
        self.assertTrue(RFBFixture.finished.wait(1))
        self.assertEqual(
            RFBFixture.observed[:4],
            [b"RFB 003.008\n", b"\x02", _vnc_response(CHALLENGE, b"viewonly"), b"\x01"],
        )
        self.assertEqual(RFBFixture.observed[4], b"")
        self.assertIsNone(self.client._stream)

    def test_raw_frame_is_bounded_and_scope_owns_socket_lifetime(self) -> None:
        RFBFixture.frame = True
        exited = []

        @contextmanager
        def scope() -> Iterator[bool]:
            yield True
            exited.append(self.client._stream is None)

        frame = self.client.snapshot(view_scope=scope)
        self.assertEqual((frame.display.width, frame.display.height), (1, 1))
        self.assertEqual(len(frame.sha256), 64)
        self.assertEqual(exited, [True])
        self.assertTrue(RFBFixture.finished.wait(1))
        self.assertEqual(RFBFixture.observed[4], struct.pack(">BBHi", 2, 0, 1, 0))
        self.assertEqual(
            RFBFixture.observed[5], struct.pack(">BBHHHH", 3, 0, 0, 0, 1, 1)
        )
        self.assertEqual(RFBFixture.observed[6], b"")

    def test_passive_admission_denial_never_connects(self) -> None:
        with self.assertRaises(PassiveDenied):
            self.client.connect(view_scope=lambda: nullcontext(False))
        self.assertEqual(RFBFixture.observed, [])

    def test_server_input_policy_must_be_attested_before_connect(self) -> None:
        with self.assertRaises(PassiveDenied):
            KasmVNCPassive(
                port=self.server.server_address[1],
                password=b"viewonly",
                # Deliberately supply a missing binding to test runtime rejection.
                server_binding=cast(KasmServerBinding, None),
            )
        self.assertEqual(RFBFixture.observed, [])

    def test_partial_frame_cannot_be_reported_as_display_snapshot(self) -> None:
        RFBFixture.frame = True
        RFBFixture.partial_frame = True
        with self.assertRaises(PassiveDenied):
            self.client.snapshot(view_scope=lambda: nullcontext(True))
        self.assertIsNone(self.client._stream)

    def test_split_frame_is_assembled_in_display_order(self) -> None:
        RFBFixture.frame = True
        RFBFixture.split_frame = True
        frame = self.client.snapshot(view_scope=lambda: nullcontext(True))
        self.assertEqual((frame.display.width, frame.display.height), (2, 1))
        self.assertEqual(frame.sha256, hashlib.sha256(bytes(range(1, 9))).hexdigest())

    def test_overlapping_rectangles_are_denied(self) -> None:
        RFBFixture.frame = True
        RFBFixture.overlap_frame = True
        with self.assertRaises(PassiveDenied):
            self.client.snapshot(view_scope=lambda: nullcontext(True))
        self.assertIsNone(self.client._stream)

    def test_vnc_authentication_must_succeed(self) -> None:
        RFBFixture.success = False
        with self.assertRaises(PassiveDenied):
            self.client.connect(view_scope=lambda: nullcontext(True))
        self.assertIsNone(self.client._stream)

    def test_security_downgrade_is_rejected(self) -> None:
        RFBFixture.security = b"\x01\x01"
        with self.assertRaises(PassiveDenied):
            self.client.connect(view_scope=lambda: nullcontext(True))
        self.assertIsNone(self.client._stream)


if __name__ == "__main__":
    unittest.main()
