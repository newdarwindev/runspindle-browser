"""Isolated native KasmVNC passive frame and server input rejection probe.

The surrounding wrapper supplies a loopback-only namespace and pinned binaries.
This probe is synthetic evidence; it does not qualify lease handback or a site.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from io import BufferedWriter
from pathlib import Path
from typing import cast

sys.path.insert(0, "/source")
from browser_runtime.kasmvnc_native import (
    KasmServerBinding,
    KasmVNCPassive,
    PassiveDenied,
    _vnc_response,
)

KASM_SHA = "7d93f67719dfc74c50627730ccc5c1cd4d13bf562532e2d470c3d7ef0e358e44"
PORT = 5997
DISPLAY = ":199"
SAFE_FLAGS = (
    "-noWebsocket",
    "-disableBasicAuth",
    "-localhost",
    "-AcceptPointerEvents=0",
    "-AcceptKeyEvents=0",
    "-AcceptCutText=0",
    "-AcceptSetDesktopSize=0",
)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_exact(stream: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise RuntimeError("RFB connection closed")
        result.extend(part)
    return bytes(result)


def input_attempt(password: bytes, x: int, y: int) -> None:
    """Deliberately send input from a separate test client to check server rights."""
    with socket.create_connection(("127.0.0.1", PORT), timeout=3) as stream:
        stream.settimeout(3)
        if read_exact(stream, 12) != b"RFB 003.008\n":
            raise RuntimeError("unexpected RFB version")
        stream.sendall(b"RFB 003.008\n")
        count = read_exact(stream, 1)[0]
        if 2 not in read_exact(stream, count):
            raise RuntimeError("VNC auth unavailable")
        stream.sendall(b"\x02")
        stream.sendall(_vnc_response(read_exact(stream, 16), password))
        if read_exact(stream, 4) != b"\0" * 4:
            raise RuntimeError("VNC auth failed")
        stream.sendall(b"\x01")
        header = read_exact(stream, 24)
        read_exact(stream, struct.unpack(">I", header[20:24])[0])

        # KasmVNC 1.5.2 uses a two-byte mask and two signed scroll fields.
        def event(mask: int) -> bytes:
            return struct.pack(">BHHHhh", 5, mask, x, y, 0, 0)

        stream.sendall(
            event(1)
            + event(0)
            + struct.pack(">BBHI", 4, 1, 0, 0x61)
            + struct.pack(">BBHI", 4, 0, 0, 0x61)
        )
        time.sleep(0.2)


def pointer_position(env: dict[str, str]) -> list[int]:
    output = subprocess.check_output(
        ["/usr/bin/xdotool", "getmouselocation", "--shell"],
        env=env,
        text=True,
        timeout=3,
    )
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    return [int(fields["X"]), int(fields["Y"])]


def event_count(path: Path) -> int:
    value = path.read_text()
    return value.count("MotionNotify event") + value.count("ButtonPress event")


def stop_group(process: subprocess.Popen[bytes], timeout: int = 5) -> int:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
    return process.returncode


def main() -> None:
    if os.geteuid() == 0:
        raise RuntimeError("unprivileged native probe required")
    interfaces = {
        line.split(":", 1)[0].strip()
        for line in Path("/proc/self/net/dev").read_text().splitlines()
        if ":" in line
    }
    if interfaces != {"lo"}:
        raise RuntimeError("loopback-only native probe required")
    if digest(Path("/test-deps/Xkasmvnc")) != KASM_SHA:
        raise RuntimeError("KasmVNC executable pin changed")

    base = Path("/evidence")
    Path("/tmp/.X11-unix").mkdir(mode=0o1777)
    password_file = base / "passwd"
    with password_file.open("xb") as output:
        subprocess.run(
            ["/usr/bin/tightvncpasswd", "-f"],
            input=b"fullpass\nviewpass\n",
            stdout=output,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
    password_file.chmod(0o600)
    server_log = (base / "xkasmvnc.log").open("xb")
    server = subprocess.Popen(
        [
            "/test-deps/Xkasmvnc",
            DISPLAY,
            "-geometry",
            "64x64",
            "-depth",
            "24",
            "-rfbport",
            str(PORT),
            "-PasswordFile",
            str(password_file),
            "-SecurityTypes",
            "VncAuth",
            "-PublicIP",
            "127.0.0.1",
            "-ac",
            "-extension",
            "GLX",
            "-nolisten",
            "tcp",
            *SAFE_FLAGS,
        ],
        stdin=subprocess.DEVNULL,
        stdout=server_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    watcher = None
    watcher_log = None
    qualified = False
    details = {}
    try:
        env = {**os.environ, "DISPLAY": DISPLAY}
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("KasmVNC exited before X ready")
            ready = subprocess.run(
                ["/usr/bin/xdpyinfo"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("KasmVNC X display never ready")
        subprocess.run(
            ["/usr/bin/xsetroot", "-solid", "#ff0000"],
            env=env,
            check=True,
            timeout=5,
        )
        unsafe_log = (base / "xkasmvnc-missing-pointer-disable.log").open("xb")
        unsafe = subprocess.Popen(
            [
                "/test-deps/Xkasmvnc",
                ":198",
                "-geometry",
                "64x64",
                "-depth",
                "24",
                "-rfbport",
                "5998",
                "-PasswordFile",
                str(password_file),
                "-SecurityTypes",
                "VncAuth",
                "-PublicIP",
                "127.0.0.1",
                "-ac",
                "-extension",
                "GLX",
                "-nolisten",
                "tcp",
                *(flag for flag in SAFE_FLAGS if flag != "-AcceptPointerEvents=0"),
            ],
            stdin=subprocess.DEVNULL,
            stdout=unsafe_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            unsafe_env = {**os.environ, "DISPLAY": ":198"}
            for _ in range(100):
                if unsafe.poll() is not None:
                    raise RuntimeError("unsafe control server exited before X ready")
                ready = subprocess.run(
                    ["/usr/bin/xdpyinfo"],
                    env=unsafe_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                if ready.returncode == 0:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("unsafe control server never became ready")
            try:
                KasmServerBinding.attest(
                    pid=unsafe.pid, port=5998, executable_sha256=KASM_SHA
                )
            except PassiveDenied:
                unsafe_binding_denied = True
            else:
                raise RuntimeError("server missing pointer disable was accepted")
        finally:
            unsafe_exit = stop_group(unsafe)
            unsafe_log.close()
        if unsafe_exit != 0:
            raise RuntimeError("unsafe control server teardown failed")
        binding = KasmServerBinding.attest(
            pid=server.pid,
            port=PORT,
            executable_sha256=KASM_SHA,
        )
        for bad in (KASM_SHA[:-1] + ("0" if KASM_SHA[-1] != "0" else "1"),):
            try:
                KasmServerBinding.attest(
                    pid=server.pid, port=PORT, executable_sha256=bad
                )
            except PassiveDenied:
                pass
            else:
                raise RuntimeError("server executable mismatch was accepted")
        viewer = KasmVNCPassive(
            port=PORT,
            password=b"viewpass",
            timeout=5,
            server_binding=binding,
        )
        display = viewer.connect(view_scope=lambda: contextlib.nullcontext(True))
        frame = viewer.snapshot(view_scope=lambda: contextlib.nullcontext(True))
        if (display.width, display.height, display.name) != (64, 64, "x11"):
            raise RuntimeError("native display disagrees")
        if len(frame.sha256) != 64 or frame.display != display:
            raise RuntimeError("native frame unavailable")
        subprocess.run(
            ["/usr/bin/xdotool", "mousemove", "--sync", "1", "1"],
            env=env,
            check=True,
            timeout=3,
        )
        watcher_log = (base / "xev.log").open("xb")
        watcher = subprocess.Popen(
            [
                "/usr/bin/stdbuf",
                "-oL",
                "/usr/bin/xev",
                "-root",
                "-event",
                "mouse",
                "-event",
                "keyboard",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=watcher_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        time.sleep(0.2)
        if watcher.poll() is not None:
            raise RuntimeError("X event observer exited")
        before = pointer_position(env)
        input_attempt(b"viewpass", 25, 25)
        after_view = pointer_position(env)
        input_attempt(b"fullpass", 30, 30)
        after_full = pointer_position(env)
        time.sleep(0.2)
        passive_events = event_count(base / "xev.log")
        passive_key_events = (base / "xev.log").read_text().count("KeyPress event") + (
            base / "xev.log"
        ).read_text().count("KeyRelease event")
        subprocess.run(
            ["/usr/bin/xdotool", "mousemove", "--sync", "40", "40"],
            env=env,
            check=True,
            timeout=3,
        )
        time.sleep(0.2)
        positive_events = event_count(base / "xev.log")
        subprocess.run(
            ["/usr/bin/xdotool", "key", "a"],
            env=env,
            check=True,
            timeout=3,
        )
        time.sleep(0.2)
        positive_key_events = (base / "xev.log").read_text().count("KeyPress event") + (
            base / "xev.log"
        ).read_text().count("KeyRelease event")
        after_local = pointer_position(env)
        details = {
            "display": display.__dict__,
            "frame_sha256": frame.sha256,
            "before": before,
            "after_view": after_view,
            "after_full": after_full,
            "passive_input_events": passive_events,
            "positive_control_events": positive_events,
            "passive_key_events": passive_key_events,
            "positive_key_events": positive_key_events,
            "after_local_control": after_local,
            "server_pid": server.pid,
            "server_starttime": binding.starttime,
            "server_listener_inode": binding.listener_inode,
            "unsafe_server_binding_denied": unsafe_binding_denied,
            "unsafe_server_exit": unsafe_exit,
        }
        if (
            before != [1, 1]
            or after_view != before
            or after_full != before
            or passive_events != 0
            or positive_events <= 0
            or passive_key_events != 0
            or positive_key_events <= 0
            or after_local != [40, 40]
        ):
            raise RuntimeError(
                "native server input rejection disagrees: "
                + json.dumps(details, sort_keys=True)
            )
        qualified = True
    finally:
        if watcher is not None:
            stop_group(watcher, 3)
            # The watcher is started only after opening its log.
            cast(BufferedWriter, watcher_log).close()
        server_exit = stop_group(server)
        server_log.close()
        if qualified:
            try:
                binding.verify()
            except PassiveDenied:
                details["stopped_server_binding_denied"] = True
            else:
                raise RuntimeError("stopped server binding remained valid")
        if qualified and server_exit == 0:
            receipt = {
                "schema": "runspindle.browser.kasmvnc-native-passive.v1",
                "status": "native_frame_and_server_input_rejection_passed",
                "source_head": os.environ.get("REVIEWED_HEAD"),
                "kasmvnc_source": "b3ab9ac88e5283e986c65236cf0ed7462ec1505e",
                "kasmvnc_sha256": digest(Path("/test-deps/Xkasmvnc")),
                "adapter_sha256": digest(
                    Path("/source/browser_runtime/kasmvnc_native.py")
                ),
                "probe_sha256": digest(Path("/probe.py")),
                "server_flags": list(SAFE_FLAGS),
                "server_exit": server_exit,
                "event_observer_stopped": watcher is not None
                and watcher.poll() is not None,
                "scope": "native passive frame and synthetic server input rejection only",
                **details,
            }
            (base / "receipt.json").write_text(
                json.dumps(receipt, sort_keys=True, indent=2) + "\n"
            )
        print(
            json.dumps(
                {
                    "qualified": qualified,
                    "server_exit": server_exit,
                    "evidence": str(base),
                },
                sort_keys=True,
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
