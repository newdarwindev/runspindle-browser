from __future__ import annotations

import socketserver
import struct
import threading
import unittest
from contextlib import nullcontext

from browser_runtime.kasmvnc_native import KasmVNCPassive, PassiveDenied, _vnc_response


CHALLENGE = bytes(range(16))


class RFBFixture(socketserver.BaseRequestHandler):
    observed: list[bytes] = []
    finished = threading.Event()
    security = b"\x01\x02"
    success = True

    def handle(self):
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
        self.request.sendall(struct.pack(">HH", 800, 600) + b"\0" * 20)
        self.request.sendall(struct.pack(">I", 7) + b"fixture")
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
    def setUp(self):
        RFBFixture.observed = []
        RFBFixture.finished = threading.Event()
        RFBFixture.security = b"\x01\x02"
        RFBFixture.success = True
        self.server = RFBServer(("127.0.0.1", 0), RFBFixture)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = KasmVNCPassive(port=self.server.server_address[1], password=b"viewonly")

    def tearDown(self):
        self.client.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def test_vnc_auth_shared_display_and_no_input_bytes(self):
        display = self.client.connect(view_scope=lambda: nullcontext(True))
        self.assertEqual((display.width, display.height, display.name), (800, 600, "fixture"))
        self.client.close()
        self.assertTrue(RFBFixture.finished.wait(1))
        self.assertEqual(RFBFixture.observed[:4], [
            b"RFB 003.008\n", b"\x02", _vnc_response(CHALLENGE, b"viewonly"), b"\x01"
        ])
        self.assertEqual(RFBFixture.observed[4], b"")

    def test_passive_admission_denial_never_connects(self):
        with self.assertRaises(PassiveDenied):
            self.client.connect(view_scope=lambda: nullcontext(False))
        self.assertEqual(RFBFixture.observed, [])

    def test_read_only_authentication_must_succeed(self):
        RFBFixture.success = False
        with self.assertRaises(PassiveDenied):
            self.client.connect(view_scope=lambda: nullcontext(True))
        self.assertIsNone(self.client._stream)

    def test_security_downgrade_is_rejected(self):
        RFBFixture.security = b"\x01\x01"
        with self.assertRaises(PassiveDenied):
            self.client.connect(view_scope=lambda: nullcontext(True))
        self.assertIsNone(self.client._stream)


if __name__ == "__main__":
    unittest.main()
