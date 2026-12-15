import array
import errno
import json
import os
import signal
import socket
import subprocess
import sys
import time
import unittest
import urllib.request
from typing import Literal, Self
from unittest.mock import patch

from browser_testing import linked_native_probe as probe


class LinkedNativeProbeChecks(unittest.TestCase):
    def test_debugger_listener_must_belong_to_exact_process(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        self.assertTrue(
            probe.process_owns_tcp_listener(os.getpid(), listener.getsockname()[1])
        )
        self.assertFalse(probe.process_owns_tcp_listener(1, listener.getsockname()[1]))

    def test_browser_websocket_readback_is_loopback_and_port_bound(self) -> None:
        port = 9871

        class Response:
            def __enter__(self) -> Self:
                return self

            def __exit__(self, *_: object) -> Literal[False]:
                return False

            def read(self, _limit: int) -> bytes:
                return json.dumps(
                    {
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/browser/exact"
                    }
                ).encode()

        with patch.object(urllib.request, "urlopen", return_value=Response()):
            self.assertEqual(
                probe.browser_websocket_url(port),
                f"ws://127.0.0.1:{port}/devtools/browser/exact",
            )

        class ForeignResponse(Response):
            def read(self, _limit: int) -> bytes:
                return json.dumps(
                    {
                        "webSocketDebuggerUrl": f"ws://127.0.0.2:{port}/devtools/browser/foreign"
                    }
                ).encode()

        with patch.object(urllib.request, "urlopen", return_value=ForeignResponse()):
            with self.assertRaises(RuntimeError):
                probe.browser_websocket_url(port)

    def test_page_websocket_readback_binds_exact_target_and_url(self) -> None:
        port = 9871
        tab_id = "fixture-tab"
        expected_url = "https://127.0.0.1:40001/"

        class Response:
            def __enter__(self) -> Self:
                return self

            def __exit__(self, *_: object) -> Literal[False]:
                return False

            def read(self, _limit: int) -> bytes:
                return json.dumps(
                    [
                        {
                            "id": tab_id,
                            "type": "page",
                            "url": expected_url,
                            "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/{tab_id}",
                        }
                    ]
                ).encode()

        with patch.object(urllib.request, "urlopen", return_value=Response()):
            self.assertEqual(
                probe.page_websocket_url(port, tab_id, expected_url),
                f"ws://127.0.0.1:{port}/devtools/page/{tab_id}",
            )

        class WrongTargetResponse(Response):
            def read(self, _limit: int) -> bytes:
                return json.dumps(
                    [
                        {
                            "id": "other-tab",
                            "type": "page",
                            "url": expected_url,
                            "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/other-tab",
                        }
                    ]
                ).encode()

        with patch.object(
            urllib.request, "urlopen", return_value=WrongTargetResponse()
        ):
            with self.assertRaises(RuntimeError):
                probe.page_websocket_url(port, tab_id, expected_url)

    def test_positive_control_counts_reject_zero_and_json_booleans(self) -> None:
        self.assertTrue(probe.positive_controls_pass(1, 1))
        self.assertFalse(probe.positive_controls_pass(0, 1))
        self.assertFalse(probe.positive_controls_pass(1, 0))
        self.assertFalse(probe.positive_controls_pass(True, 1))
        self.assertFalse(probe.positive_controls_pass(1, True))

    def test_page_receipts_bind_positive_controls_and_drain_passive_phase(self) -> None:
        receipts = [
            {"type": "pointerdown", "phase": "positive-control"},
            {"type": "keydown", "phase": "positive-control"},
            {"type": "pointerdown", "phase": "passive"},
            {"type": "barrier", "phase": "post-passive"},
        ]
        self.assertEqual(probe.summarize_control_receipts(receipts), (1, 1, 1, True))
        delayed = [
            {"type": "pointerdown", "phase": "positive-control"},
            {"type": "keydown", "phase": "positive-control"},
            {"type": "barrier", "phase": "post-passive"},
        ]
        self.assertEqual(probe.summarize_control_receipts(delayed), (1, 1, 0, True))
        self.assertEqual(
            probe.summarize_control_receipts(receipts[:-1]), (1, 1, 1, False)
        )

    def test_phase_barrier_requires_exact_phase(self) -> None:
        receipts = [
            {"type": "barrier", "phase": "positive-control"},
            {"type": "barrier", "phase": "post-passive"},
        ]
        self.assertTrue(probe.has_phase_barrier(receipts, "positive-control"))
        self.assertTrue(probe.has_phase_barrier(receipts, "post-passive"))
        self.assertFalse(probe.has_phase_barrier(receipts, "passive"))

    def test_passive_pointer_receipt_uses_worker_position_and_requires_stability(
        self,
    ) -> None:
        expected = [700, 500]
        self.assertTrue(probe.passive_pointer_unchanged(expected, expected, expected))
        self.assertFalse(probe.passive_pointer_unchanged([40, 40], expected, expected))
        self.assertFalse(probe.passive_pointer_unchanged(expected, [1, 1], expected))

    def test_window_selection_requires_exact_fixture_profile_process(self) -> None:
        windows = [{"window": "0x1", "pid": "100"}, {"window": "0x2", "pid": "200"}]
        self.assertEqual(probe.select_fixture_window(windows, {"200"}), "0x2")
        self.assertIsNone(probe.select_fixture_window(windows, {"300"}))
        self.assertIsNone(probe.select_fixture_window(windows, {"100", "200"}))

    def test_profile_argument_must_match_exact_user_data_directory(self) -> None:
        expected = "--user-data-dir=/evidence/state/profiles/prof_fixture"
        self.assertTrue(probe.has_exact_profile_argument([expected], expected))
        self.assertFalse(
            probe.has_exact_profile_argument([expected + "-other"], expected)
        )
        self.assertFalse(
            probe.has_exact_profile_argument(["--other=" + expected], expected)
        )

    def test_process_group_inventory_detects_descendant_after_leader_exits(
        self,
    ) -> None:
        parent_channel, child_channel = socket.socketpair()
        sender = """
import array, os, socket, subprocess, sys
channel = socket.socket(fileno=int(sys.argv[1]))
child = subprocess.Popen(['/bin/sleep', '30'], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
descriptor = None
try:
    descriptor = os.pidfd_open(child.pid)
    channel.sendmsg([str(child.pid).encode()],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [descriptor]).tobytes())])
    if channel.recv(1) != b'1':
        child.terminate()
        child.wait(timeout=3)
except BaseException:
    if child.poll() is None:
        child.terminate()
        child.wait(timeout=3)
    raise
finally:
    if descriptor is not None:
        os.close(descriptor)
    channel.close()
"""
        leader = None
        descendant = None
        descendant_start = None
        descendant_fd = None
        try:
            leader = subprocess.Popen(
                [sys.executable, "-c", sender, str(child_channel.fileno())],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(child_channel.fileno(),),
                start_new_session=True,
            )
            child_channel.close()
            message, ancillary, _, _ = parent_channel.recvmsg(
                64, socket.CMSG_SPACE(array.array("i").itemsize)
            )
            descendant = int(message)
            for level, kind, data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    received = array.array("i")
                    received.frombytes(data[: received.itemsize])
                    if received:
                        descendant_fd = received[0]
                        break
            self.assertIsNotNone(descendant_fd)
            descendant_start = probe.process_starttime(descendant)
            parent_channel.sendall(b"1")
            leader.wait(timeout=3)
            self.assertTrue(probe.process_identity_alive(descendant, descendant_start))
            self.assertTrue(probe.process_group_alive({leader.pid}))
        finally:
            parent_channel.close()
            child_channel.close()
            try:
                if leader is not None and leader.poll() is None:
                    leader.wait(timeout=6)
            finally:
                if descendant_fd is not None:
                    try:
                        signal.pidfd_send_signal(descendant_fd, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    finally:
                        os.close(descendant_fd)
        deadline = time.monotonic() + 3
        while probe.process_group_alive({leader.pid}) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(probe.process_group_alive({leader.pid}))
        if descendant is not None and descendant_start is not None:
            self.assertFalse(probe.process_identity_alive(descendant, descendant_start))

    def test_listener_inventory_requires_positive_refusal_for_absence(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        try:
            self.assertTrue(probe.port_accepting(listener.getsockname()[1]))
            port = listener.getsockname()[1]
        finally:
            listener.close()
        self.assertFalse(probe.port_accepting(port))
        with patch.object(socket.socket, "connect_ex", return_value=errno.EHOSTUNREACH):
            with self.assertRaises(OSError):
                probe.port_accepting(port)


if __name__ == "__main__":
    unittest.main()
