import errno
import os
import signal
import socket
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from browser_testing import linked_native_probe as probe


class LinkedNativeProbeChecks(unittest.TestCase):
    def test_positive_control_counts_reject_zero_and_json_booleans(self):
        self.assertTrue(probe.positive_controls_pass(1, 1))
        self.assertFalse(probe.positive_controls_pass(0, 1))
        self.assertFalse(probe.positive_controls_pass(1, 0))
        self.assertFalse(probe.positive_controls_pass(True, 1))
        self.assertFalse(probe.positive_controls_pass(1, True))

    def test_process_group_inventory_detects_descendant_after_leader_exits(self):
        leader = subprocess.Popen(
            [sys.executable, "-c",
             "import subprocess,sys; p=subprocess.Popen(['/bin/sleep','30'],"
             "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
             "print(p.pid,flush=True)"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True,
            start_new_session=True,
        )
        descendant = None
        descendant_start = None
        descendant_fd = None
        try:
            descendant = int(leader.stdout.readline())
            descendant_start = probe.process_starttime(descendant)
            descendant_fd = os.pidfd_open(descendant)
            leader.wait(timeout=3)
            self.assertTrue(probe.process_identity_alive(descendant, descendant_start))
            self.assertTrue(probe.process_group_alive({leader.pid}))
        finally:
            if leader.stdout is not None:
                leader.stdout.close()
            if leader.poll() is None:
                leader.terminate()
                leader.wait(timeout=3)
            if descendant_fd is not None:
                try:
                    signal.pidfd_send_signal(descendant_fd, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 3
        while probe.process_group_alive({leader.pid}) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(probe.process_group_alive({leader.pid}))
        if descendant is not None and descendant_start is not None:
            self.assertFalse(probe.process_identity_alive(descendant, descendant_start))
        if descendant_fd is not None:
            os.close(descendant_fd)

    def test_listener_inventory_requires_positive_refusal_for_absence(self):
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
