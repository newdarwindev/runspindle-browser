import errno
import os
import socket
import subprocess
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

    def test_process_group_inventory_detects_child_until_reaped(self):
        child = subprocess.Popen(
            ["/bin/sleep", "30"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            starttime = probe.process_starttime(child.pid)
            self.assertTrue(probe.process_identity_alive(child.pid, starttime))
            self.assertTrue(probe.process_group_alive({child.pid}))
        finally:
            child.terminate()
            child.wait(timeout=3)
        self.assertFalse(probe.process_identity_alive(child.pid, starttime))
        self.assertFalse(probe.process_group_alive({child.pid}))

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
