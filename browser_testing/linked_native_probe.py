"""Pinned headed PinchTab and passive KasmVNC on one isolated X display.

Synthetic local evidence only. The source uses a fixture authority and does
not provide production handback, identity issuance, or CI admission.
"""

import contextlib
import errno
import hashlib
import http.client
import http.server
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, Protocol, TypedDict, cast

sys.path.insert(0, "/source")
from browser_runtime.control_leases import Guard, PassiveStatus, Transfer
from browser_runtime.credentials import Target
from browser_runtime.effects import Denied
from browser_runtime.kasmvnc_native import KasmServerBinding, KasmVNCPassive
from browser_runtime.pinchtab_native import (
    NativeDenied,
    PinchTabNative,
    PinchTabServerBinding,
)
from browser_testing.kasmvnc_native_probe import (
    event_count,
    input_attempt,
    pointer_position,
)
from tests.test_control_leases import AGENT, HUMAN, ControlFixture
from tests.test_guarded_effects import TARGET
from tools.browser_cdp import DevTools, evaluate

# The probe temporarily installs callbacks on these specific objects.
# Describe the writable hooks separately from the regular bound methods.
if TYPE_CHECKING:
    from browser_runtime.control_leases import LeaseStore

    class _WireHook(Protocol):
        _json: Callable[..., object]

    class _CleanupThread(Protocol):
        def join(self, timeout: float) -> object: ...

    class _ConnectionHook(Protocol):
        connect: Callable[[http.client.HTTPConnection], None]

    from browser_runtime.control_leases import FenceReceipt

    class _FixtureHook(Protocol):
        fence: Callable[[Transfer, Guard], FenceReceipt]

    class _ChromiumProcess(TypedDict):
        pid: int
        display: bool
        headless: bool
        fixture_profile: bool
        debug_port: str | None
        debug_args: list[str]
        starttime: int


BASE = Path("/evidence")
PINCH_SHA = "9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842"
KASM_SHA = "7d93f67719dfc74c50627730ccc5c1cd4d13bf562532e2d470c3d7ef0e358e44"
SAFE = (
    "-noWebsocket",
    "-disableBasicAuth",
    "-localhost",
    "-AcceptPointerEvents=0",
    "-AcceptKeyEvents=0",
    "-AcceptCutText=0",
    "-AcceptSetDesktopSize=0",
)


class Site(http.server.BaseHTTPRequestHandler):
    submissions = 0
    control_events: list[dict[str, object]] = []

    def log_message(self, *_: object) -> None:
        pass

    def respond(
        self, status: int, body: bytes = b"", location: str | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self.respond(
                200,
                b"""<html><body style="background:#f00">
<form action="/submit" method="post"><button type="submit">Submit fixture</button></form>
<script>
let inputPhase = 'passive';
let phaseStep = 0;
const markerPhases = ['positive-control', 'passive', 'post-passive'];
let receiptQueue = Promise.resolve();
function recordReceipt(receipt) {
  receiptQueue = receiptQueue.then(() => fetch('/control-event', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(receipt)
  })).then(response => {
    if (!response.ok) throw new Error('receipt rejected');
  });
}
document.addEventListener('pointerdown', event => {
  if (event.button === 2 && event.isTrusted && phaseStep < markerPhases.length) {
    event.preventDefault();
    event.stopPropagation();
    inputPhase = markerPhases[phaseStep++];
    recordReceipt({type: 'barrier', phase: inputPhase});
    return;
  }
  recordReceipt({type: 'pointerdown', phase: inputPhase});
});
document.addEventListener('contextmenu', event => event.preventDefault());
document.addEventListener('keydown', () => recordReceipt({type: 'keydown', phase: inputPhase}));
</script></body></html>""",
            )
        elif self.path == "/confirmation":
            self.respond(
                200,
                b'<html><body style="background:#0f0"><h1>Confirmed</h1></body></html>',
            )
        elif self.path == "/ledger":
            self.respond(200, str(type(self).submissions).encode())
        else:
            self.respond(404)

    def do_POST(self) -> None:
        if self.path == "/submit":
            type(self).submissions += 1
            self.respond(303, location="/confirmation")
        elif self.path == "/control-event":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 512:
                    raise ValueError
                event = json.loads(self.rfile.read(length))
                if (
                    type(event) is not dict
                    or event.get("type") not in ("pointerdown", "keydown", "barrier")
                    or event.get("phase")
                    not in ("positive-control", "passive", "post-passive")
                    or (
                        event["type"] == "barrier"
                        and event.get("phase")
                        not in ("positive-control", "passive", "post-passive")
                    )
                ):
                    raise ValueError
            except (ValueError, json.JSONDecodeError):
                self.respond(400)
                return
            type(self).control_events.append(event)
            self.respond(204)
        else:
            self.respond(404)


def digest(path: str | Path) -> str:
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stop(process: subprocess.Popen[bytes] | None) -> int | None:
    if process is None:
        return None
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
    return process.returncode


def process_alive(pid: int) -> bool:
    return Path(f"/proc/{pid}").exists()


def process_starttime(pid: int) -> int:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return int(fields[19])


def process_identity_alive(pid: int, starttime: int) -> bool:
    try:
        return process_starttime(pid) == starttime
    except FileNotFoundError:
        return False


def process_group_alive(groups: Collection[int]) -> bool:
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text().rsplit(") ", 1)[1].split()
        except FileNotFoundError:
            continue
        if len(fields) <= 2:
            raise RuntimeError("process inventory record is incomplete")
        if int(fields[2]) in groups:
            return True
    return False


def headed_chromium_alive() -> bool:
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            command = (entry / "cmdline").read_bytes().replace(b"\0", b" ")
            environment = (entry / "environ").read_bytes().split(b"\0")
        except FileNotFoundError:
            continue
        if (
            b"chromium" in command
            and b"DISPLAY=:199" in environment
            and b"--headless" not in command
        ):
            return True
    return False


def port_accepting(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.2)
        result = probe.connect_ex(("127.0.0.1", port))
    if result == 0:
        return True
    if result == errno.ECONNREFUSED:
        return False
    raise OSError(result, "listener probe outcome is indeterminate")


def process_owns_tcp_listener(pid: int, port: int) -> bool:
    if (
        type(pid) is not int
        or pid < 1
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        return False
    try:
        process = Path(f"/proc/{pid}")
        socket_inodes = set()
        for descriptor in (process / "fd").iterdir():
            try:
                target = os.readlink(descriptor)
            except FileNotFoundError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                socket_inodes.add(target[8:-1])
        listeners = set()
        for line in Path("/proc/self/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if (
                fields[1] == f"0100007F:{port:04X}"
                and fields[3] == "0A"
                and fields[9] in socket_inodes
            ):
                listeners.add(fields[9])
        return len(listeners) == 1
    except (FileNotFoundError, PermissionError, OSError, IndexError):
        return False


def browser_websocket_url(port: int) -> str:
    request = urllib.request.Request(f"http://127.0.0.1:{port}/json/version")
    with urllib.request.urlopen(request, timeout=2) as response:
        payload = json.loads(response.read(65536))
    url = payload.get("webSocketDebuggerUrl") if isinstance(payload, dict) else None
    try:
        parsed = urllib.parse.urlsplit(url) if isinstance(url, str) else None
        parsed_port = parsed.port if parsed is not None else None
    except ValueError:
        parsed = None
        parsed_port = None
    if (
        parsed is None
        or parsed.scheme != "ws"
        or parsed.hostname != "127.0.0.1"
        or parsed_port != port
        or not parsed.path.startswith("/devtools/browser/")
    ):
        raise RuntimeError("Chromium debugger endpoint readback disagrees")
    return cast(str, url)


def page_websocket_url(port: int, tab_id: str, expected_url: str) -> str:
    request = urllib.request.Request(f"http://127.0.0.1:{port}/json/list")
    with urllib.request.urlopen(request, timeout=2) as response:
        payload = json.loads(response.read(65536))
    rows = (
        [
            row
            for row in payload
            if isinstance(row, dict)
            and row.get("id") == tab_id
            and row.get("type") == "page"
            and row.get("url") == expected_url
        ]
        if isinstance(payload, list)
        else []
    )
    if len(rows) != 1:
        raise RuntimeError("Chromium page target readback disagrees")
    url = rows[0].get("webSocketDebuggerUrl")
    try:
        parsed = urllib.parse.urlsplit(url) if isinstance(url, str) else None
        parsed_port = parsed.port if parsed is not None else None
    except ValueError:
        parsed = None
        parsed_port = None
    if (
        parsed is None
        or parsed.scheme != "ws"
        or parsed.hostname != "127.0.0.1"
        or parsed_port != port
        or parsed.path != f"/devtools/page/{tab_id}"
    ):
        raise RuntimeError("Chromium page debugger endpoint disagrees")
    return cast(str, url)


def dispatch_pointer_control(client: DevTools, x: float, y: float, button: str) -> None:
    for event_type in ("mousePressed", "mouseReleased"):
        client.call(
            "Input.dispatchMouseEvent",
            {
                "type": event_type,
                "x": x,
                "y": y,
                "button": button,
                "clickCount": 1,
            },
        )


def dispatch_key_control(client: DevTools, key: str, virtual_code: int) -> None:
    for event_type in ("keyDown", "keyUp"):
        client.call(
            "Input.dispatchKeyEvent",
            {
                "type": event_type,
                "key": key,
                "code": key,
                "windowsVirtualKeyCode": virtual_code,
            },
        )


def positive_controls_pass(events: object, key_events: object) -> bool:
    return (
        type(events) is int
        and events >= 1
        and type(key_events) is int
        and key_events >= 1
    )


def has_phase_barrier(events: Iterable[object], phase: str) -> bool:
    return any(
        event.get("type") == "barrier" and event.get("phase") == phase
        for event in events
        if isinstance(event, dict)
    )


def summarize_control_receipts(events: Sequence[object]) -> tuple[int, int, int, bool]:
    positive_pointer = sum(
        event.get("type") == "pointerdown" and event.get("phase") == "positive-control"
        for event in events
        if isinstance(event, dict)
    )
    positive_keys = sum(
        event.get("type") == "keydown" and event.get("phase") == "positive-control"
        for event in events
        if isinstance(event, dict)
    )
    passive_events = sum(
        event.get("phase") in ("passive", "post-passive")
        and event.get("type") in ("pointerdown", "keydown")
        for event in events
        if isinstance(event, dict)
    )
    barrier = any(
        event.get("type") == "barrier" and event.get("phase") == "post-passive"
        for event in events
        if isinstance(event, dict)
    )
    return positive_pointer, positive_keys, passive_events, barrier


def passive_pointer_unchanged(
    before: list[int], after: list[int], expected: list[int]
) -> bool:
    return before == expected and after == expected


def select_fixture_window(
    windows_by_pid: Iterable[dict[str, str]], fixture_pids: Collection[str]
) -> str | None:
    matches = [row["window"] for row in windows_by_pid if row["pid"] in fixture_pids]
    return matches[0] if len(matches) == 1 else None


def has_exact_profile_argument(arguments: Collection[str], expected: str) -> bool:
    return expected in arguments


def api(route: str, method: str = "GET", body: dict[str, object] | None = None) -> Any:
    # Raw JSON has no guaranteed mapping shape at the decode boundary.
    request = urllib.request.Request(
        "http://127.0.0.1:9867" + route,
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={
            "Authorization": "Bearer synthetic-linked-token",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.loads(response.read(1 << 20))


def main() -> None:
    if os.geteuid() == 0:
        raise RuntimeError("unprivileged linked probe required")
    interfaces = {
        line.split(":", 1)[0].strip()
        for line in Path("/proc/self/net/dev").read_text().splitlines()
        if ":" in line
    }
    if interfaces != {"lo"}:
        raise RuntimeError("loopback-only linked probe required")
    if (
        digest("/test-deps/pinchtab") != PINCH_SHA
        or digest("/test-deps/Xkasmvnc") != KASM_SHA
    ):
        raise RuntimeError("linked native pin mismatch")
    Path("/tmp/.X11-unix").mkdir(mode=0o1777)
    home = BASE / "home"
    home.mkdir()
    env = {
        **os.environ,
        "HOME": str(home),
        "DISPLAY": ":199",
        "PINCHTAB_CONFIG": str(BASE / "config.json"),
    }
    password = BASE / "passwd"
    with password.open("xb") as output:
        subprocess.run(
            ["/usr/bin/tightvncpasswd", "-f"],
            input=b"fullpass\nviewpass\n",
            stdout=output,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
    password.chmod(0o600)
    kasm_log = (BASE / "xkasmvnc.log").open("xb")
    pinch_log = (BASE / "pinchtab.log").open("xb")
    kasm = pinch = restarted = page_cdp = None
    owned_pids = []
    owned_groups = []
    chromium_identities = []
    site = thread = watcher = watcher_log = store = restarted_log = None
    details: dict[str, object] = {"status": "blocked"}
    qualified = False
    try:
        kasm = subprocess.Popen(
            [
                "/test-deps/Xkasmvnc",
                ":199",
                "-geometry",
                "800x600",
                "-depth",
                "24",
                "-rfbport",
                "5997",
                "-PasswordFile",
                str(password),
                "-SecurityTypes",
                "VncAuth",
                "-PublicIP",
                "127.0.0.1",
                "-ac",
                "-extension",
                "GLX",
                "-nolisten",
                "tcp",
                *SAFE,
            ],
            stdin=subprocess.DEVNULL,
            stdout=kasm_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        owned_pids.append(kasm.pid)
        owned_groups.append(os.getpgid(kasm.pid))
        for _ in range(100):
            if kasm.poll() is not None:
                raise RuntimeError("KasmVNC exited")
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
            raise RuntimeError("X display not ready")
        binding = KasmServerBinding.attest(
            pid=kasm.pid, port=5997, executable_sha256=KASM_SHA
        )
        viewer = KasmVNCPassive(
            port=5997, password=b"viewpass", timeout=5, server_binding=binding
        )
        initial = viewer.snapshot(view_scope=lambda: contextlib.nullcontext(True))
        cert_config = BASE / "openssl.cnf"
        cert_config.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyCertSign\n"
        )
        cert, key = BASE / "cert.pem", BASE / "key.pem"
        subprocess.run(
            [
                "/usr/bin/openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-config",
                str(cert_config),
                "-keyout",
                str(key),
                "-out",
                str(cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        nss = home / ".pki" / "nssdb"
        nss.mkdir(parents=True)
        subprocess.run(
            ["/test-deps/certutil", "-N", "--empty-password", "-d", "sql:" + str(nss)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        subprocess.run(
            [
                "/test-deps/certutil",
                "-A",
                "-d",
                "sql:" + str(nss),
                "-n",
                "linked-fixture",
                "-t",
                "C,,",
                "-i",
                str(cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        Site.control_events = []
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        site.socket = tls.wrap_socket(site.socket, server_side=True)
        thread = threading.Thread(target=site.serve_forever, daemon=True)
        thread.start()
        origin = f"https://127.0.0.1:{site.server_port}"
        (BASE / "config.json").write_text(
            json.dumps(
                {
                    "configVersion": "0.8.0",
                    "server": {
                        "port": "9867",
                        "bind": "127.0.0.1",
                        "token": "synthetic-linked-token",
                        "stateDir": str(BASE / "state"),
                    },
                    "browser": {"binary": "/usr/lib/chromium/chromium"},
                    "instanceDefaults": {"mode": "headed"},
                }
            )
        )
        pinch = subprocess.Popen(
            [
                "/test-deps/pinchtab",
                "server",
                "--bind",
                "127.0.0.1",
                "--port",
                "9867",
                "--headed",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=pinch_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        owned_pids.append(pinch.pid)
        owned_groups.append(os.getpgid(pinch.pid))
        for _ in range(100):
            if pinch.poll() is not None:
                raise RuntimeError("PinchTab exited")
            try:
                if api("/health").get("status") == "ok":
                    break
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("PinchTab not ready")
        profile = api("/profiles", "POST", {"name": "headed-linked-fixture"})
        instance = api(
            "/instances/start", "POST", {"profileId": profile["id"], "mode": "headed"}
        )
        current = None
        for _ in range(100):
            current = api("/instances/" + instance["id"])
            if current.get("status") == "running":
                break
            if current.get("status") == "error":
                raise RuntimeError("headed instance error")
            time.sleep(0.2)
        else:
            raise RuntimeError("headed instance not ready")
        tab = api(
            "/instances/" + instance["id"] + "/tabs/open", "POST", {"url": origin}
        )
        tab_id = tab["tabId"]
        pinch_binding = PinchTabServerBinding.attest(
            pid=pinch.pid, host="127.0.0.1", port=9867, executable_sha256=PINCH_SHA
        )
        client = PinchTabNative(
            host="127.0.0.1",
            port=9867,
            token="synthetic-linked-token",
            instance_id=instance["id"],
            profile_id=profile["id"],
            tab_id=tab_id,
            expected_origin=origin,
            server_binding=pinch_binding,
        )
        for _ in range(60):
            try:
                observed = client.observe()
                snap = api("/tabs/" + tab_id + "/snapshot")
                buttons = [
                    node
                    for node in snap["nodes"]
                    if node.get("role") == "button"
                    and node.get("name") == "Submit fixture"
                ]
                if observed.url == origin + "/" and len(buttons) == 1:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("initial fixture button not observed")
        ref = buttons[0]["ref"]
        time.sleep(0.3)
        chromium: list[_ChromiumProcess] = []
        fixture_profile_marker = (
            f"--user-data-dir={BASE}/state/profiles/{profile['id']}"
        )
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                arguments = [
                    value.decode(errors="replace")
                    for value in (proc / "cmdline").read_bytes().split(b"\0")
                    if value
                ]
                if not any("chromium" in value for value in arguments):
                    continue
                environ = (proc / "environ").read_bytes().split(b"\0")
                debug_port = next(
                    (
                        value.partition("=")[2]
                        for value in arguments
                        if value.startswith("--remote-debugging-port=")
                    ),
                    None,
                )
                chromium.append(
                    {
                        "pid": int(proc.name),
                        "display": b"DISPLAY=:199" in environ,
                        "headless": "--headless" in arguments,
                        "fixture_profile": has_exact_profile_argument(
                            arguments, fixture_profile_marker
                        ),
                        "debug_port": debug_port,
                        "debug_args": [
                            value
                            for value in arguments
                            if value.startswith(
                                ("--user-data-dir=", "--remote-debugging-")
                            )
                        ],
                        "starttime": process_starttime(int(proc.name)),
                    }
                )
            except OSError:
                continue
        fixture_processes = [
            proc
            for proc in chromium
            if proc["display"] and not proc["headless"] and proc["fixture_profile"]
        ]
        if len(fixture_processes) != 1:
            raise RuntimeError("fixture Chromium process is ambiguous")
        debug_port = fixture_processes[0]["debug_port"]
        if (
            not isinstance(debug_port, str)
            or not debug_port.isdigit()
            or not process_owns_tcp_listener(
                fixture_processes[0]["pid"], int(debug_port)
            )
        ):
            raise RuntimeError("fixture Chromium debugger listener binding disagrees")
        debugger_url = browser_websocket_url(int(debug_port))
        cdp = DevTools(debugger_url)
        try:
            cdp.call("Target.activateTarget", {"targetId": tab_id})
            target_info = cdp.call("Target.getTargetInfo", {"targetId": tab_id}).get(
                "targetInfo"
            )
        finally:
            cdp.close()
        if (
            not isinstance(target_info, dict)
            or target_info.get("targetId") != tab_id
            or target_info.get("url") != origin + "/"
        ):
            raise RuntimeError("activated Chromium target readback disagrees")
        focused_tab_id = target_info["targetId"]
        page_cdp = DevTools(page_websocket_url(int(debug_port), tab_id, origin + "/"))
        time.sleep(0.2)
        chromium_identities = [
            (row["pid"], row["starttime"])
            for row in chromium
            if row["display"] and not row["headless"]
        ]
        lease_dir = BASE / "synthetic-lease"
        lease_dir.mkdir()
        fixture = ControlFixture(lease_dir)
        generation = f"pinchtab-{pinch.pid}-{pinch_binding.starttime}"
        native_target = replace(
            TARGET,
            binding=replace(
                TARGET.binding, browser=instance["id"], tab=tab_id, origin=origin
            ),
            native_session=generation,
            frame=tab_id,
            frame_origin=origin,
        )

        def native_input_target(epoch: int = 1) -> Target:
            return replace(
                native_target,
                binding=replace(
                    native_target.binding, epoch=epoch, operation="command"
                ),
            )

        fixture.observed = native_target
        fixture.grant = Transfer(native_target, "initialize", None, AGENT, 0, 20.0)
        store = fixture.store()
        if store.transfer("admitted") != "active":
            raise RuntimeError("synthetic native lease not active")
        prior = fixture.input(AGENT, 1)
        fixture.grant = replace(
            prior,
            effect=replace(
                prior.effect,
                target=replace(
                    native_target,
                    binding=replace(native_target.binding, operation="command"),
                ),
            ),
        )
        subprocess.run(
            ["/usr/bin/xdotool", "mousemove", "--sync", "1", "1"],
            env=env,
            check=True,
            timeout=3,
        )
        windows = subprocess.check_output(
            ["/usr/bin/xdotool", "search", "--onlyvisible", "--class", "chromium"],
            env=env,
            text=True,
            timeout=3,
        ).splitlines()
        fixture_pids = {
            str(proc["pid"])
            for proc in chromium
            if proc["display"] and not proc["headless"] and proc["fixture_profile"]
        }
        windows_by_pid = []
        for candidate in windows:
            candidate = candidate.strip()
            if not candidate.isdigit() or int(candidate) <= 0:
                continue
            properties = subprocess.check_output(
                ["/usr/bin/xprop", "-id", candidate, "_NET_WM_PID"],
                env=env,
                text=True,
                timeout=3,
            )
            pid = properties.rsplit("=", 1)[-1].strip()
            windows_by_pid.append({"window": candidate, "pid": pid})
        window_id = select_fixture_window(windows_by_pid, fixture_pids)
        if window_id is None:
            details["fixture_window_inventory"] = windows_by_pid
            details["fixture_process_count"] = len(fixture_pids)
            raise RuntimeError("exact headed fixture browser window unavailable")
        watcher_log = (BASE / "xev.log").open("xb")
        watcher = subprocess.Popen(
            [
                "/usr/bin/stdbuf",
                "-oL",
                "/usr/bin/xev",
                "-id",
                window_id,
                "-event",
                "mouse",
                "-event",
                "button",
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
        subprocess.run(
            ["/usr/bin/xdotool", "windowraise", window_id],
            env=env,
            check=True,
            timeout=3,
        )
        subprocess.run(
            ["/usr/bin/xdotool", "windowfocus", "--sync", window_id],
            env=env,
            check=True,
            timeout=3,
        )
        focused = subprocess.check_output(
            ["/usr/bin/xdotool", "getwindowfocus"],
            env=env,
            text=True,
            timeout=3,
        ).strip()
        if not focused or int(focused, 0) != int(window_id):
            raise RuntimeError("headed browser window did not receive focus")
        page_state = evaluate(
            page_cdp,
            "({focused:document.hasFocus(),visibility:document.visibilityState,"
            "width:innerWidth,height:innerHeight,control:(()=>{"
            "const x=Math.min(400,innerWidth-1),y=Math.min(300,innerHeight-1);"
            "const e=document.elementFromPoint(x,y);"
            "return {x,y,target:!!e,"
            'interactive:!!e?.closest("a,button,input,select,textarea,[role=button]")};'
            "})()})",
        )
        if (
            not isinstance(page_state, dict)
            or page_state.get("focused") is not True
            or page_state.get("visibility") != "visible"
            or type(page_state.get("width")) is not int
            or page_state["width"] < 2
            or type(page_state.get("height")) is not int
            or page_state["height"] < 2
            or not isinstance(page_state.get("control"), dict)
            or page_state["control"].get("target") is not True
            or page_state["control"].get("interactive") is not False
        ):
            raise RuntimeError("headed fixture page focus readback disagrees")
        control_x = page_state["control"]["x"]
        control_y = page_state["control"]["y"]
        details["page_focus_readback"] = page_state
        evaluate(
            page_cdp,
            "window.__linkedProbeEvents=[];"
            'document.addEventListener("pointerdown",e=>window.__linkedProbeEvents.push('
            '{type:"pointerdown",trusted:e.isTrusted,button:e.button,x:e.clientX,y:e.clientY}),true);'
            'document.addEventListener("keydown",e=>window.__linkedProbeEvents.push('
            '{type:"keydown",trusted:e.isTrusted,key:e.key}),true);true',
        )
        headed = viewer.snapshot(view_scope=lambda: contextlib.nullcontext(True))
        before_pointer = pointer_position(env)
        Site.control_events.clear()
        input_attempt(b"viewpass", 25, 25)
        after_view = pointer_position(env)
        input_attempt(b"fullpass", 30, 30)
        after_full = pointer_position(env)
        time.sleep(0.2)
        passive_events = event_count(BASE / "xev.log")
        passive_keys = (BASE / "xev.log").read_text().count("KeyPress event")
        subprocess.run(
            ["/usr/bin/xdotool", "mousemove", "--sync", "700", "500"],
            env=env,
            check=True,
            timeout=3,
        )
        dispatch_pointer_control(page_cdp, control_x, control_y, "right")
        details["cdp_positive_pointer_readback"] = evaluate(
            page_cdp, "window.__linkedProbeEvents.slice(0,4)"
        )
        positive_phase_deadline = time.monotonic() + 3
        while time.monotonic() < positive_phase_deadline and not any(
            event.get("type") == "barrier" and event.get("phase") == "positive-control"
            for event in Site.control_events
        ):
            time.sleep(0.02)
        _, _, initial_passive_page_events, _ = summarize_control_receipts(
            Site.control_events
        )
        positive_barrier = has_phase_barrier(Site.control_events, "positive-control")
        details["site_control_event_receipts"] = Site.control_events[:20]
        if not positive_barrier:
            try:
                details["page_control_events"] = evaluate(
                    page_cdp, "window.__linkedProbeEvents.slice(0,8)"
                )
                details["page_input_phase"] = evaluate(page_cdp, "inputPhase")
                details["positive_marker_diagnostic"] = {
                    "fixture_geometry": subprocess.check_output(
                        ["/usr/bin/xdotool", "getwindowgeometry", "--shell", window_id],
                        env=env,
                        text=True,
                        timeout=3,
                    ).splitlines(),
                    "root_window_ids": [
                        line.strip().split()[0]
                        for line in subprocess.check_output(
                            ["/usr/bin/xwininfo", "-root", "-tree"],
                            env=env,
                            text=True,
                            timeout=3,
                        ).splitlines()
                        if line.startswith("     0x")
                    ],
                    "pointer_window": subprocess.check_output(
                        ["/usr/bin/xdotool", "getmouselocation", "--shell"],
                        env=env,
                        text=True,
                        timeout=3,
                    ).splitlines(),
                    "root_stacking": subprocess.run(
                        ["/usr/bin/xprop", "-root", "_NET_CLIENT_LIST_STACKING"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    ).stdout.strip(),
                    "focused_window": focused,
                }
            except (OSError, subprocess.SubprocessError):
                details["positive_marker_diagnostic"] = {"status": "unavailable"}
        details.update(
            {
                "focused_window_id": focused,
                "observed_window_id": window_id,
                "focused_tab_id": focused_tab_id,
                "focused_fixture_frame_sha256": headed.sha256,
                "fixture_window_inventory": windows_by_pid,
                "fixture_process_count": len(fixture_pids),
                "initial_passive_pointer": [before_pointer, after_view, after_full],
                "initial_passive_x_events": passive_events,
                "initial_passive_key_events": passive_keys,
                "initial_passive_page_events": initial_passive_page_events,
                "positive_phase_barrier": positive_barrier,
            }
        )
        if (
            before_pointer != [1, 1]
            or after_view != before_pointer
            or after_full != before_pointer
            or passive_events
            or passive_keys
            or not positive_barrier
            or initial_passive_page_events
            or bool(Site.submissions)
        ):
            raise RuntimeError("passive viewer input reached headed browser")
        Site.control_events.clear()
        dispatch_pointer_control(page_cdp, control_x, control_y, "left")
        dispatch_key_control(page_cdp, "a", 65)
        positive_deadline = time.monotonic() + 3
        positive_events = positive_keys = 0
        while time.monotonic() < positive_deadline:
            positive_events = sum(
                event.get("type") == "pointerdown"
                and event.get("phase") == "positive-control"
                for event in Site.control_events
            )
            positive_keys = sum(
                event.get("type") == "keydown"
                and event.get("phase") == "positive-control"
                for event in Site.control_events
            )
            if positive_controls_pass(positive_events, positive_keys):
                break
            time.sleep(0.05)
        dispatch_pointer_control(page_cdp, control_x, control_y, "right")
        passive_phase_deadline = time.monotonic() + 3
        while time.monotonic() < passive_phase_deadline and not any(
            event.get("type") == "barrier" and event.get("phase") == "passive"
            for event in Site.control_events
        ):
            time.sleep(0.02)
        xev_before_passive = event_count(BASE / "xev.log")
        keys_before_passive = (BASE / "xev.log").read_text().count("KeyPress event")
        input_attempt(b"viewpass", 25, 25)
        after_second_view = pointer_position(env)
        input_attempt(b"fullpass", 30, 30)
        after_second_full = pointer_position(env)
        passive_events += event_count(BASE / "xev.log") - xev_before_passive
        passive_keys += (BASE / "xev.log").read_text().count(
            "KeyPress event"
        ) - keys_before_passive
        dispatch_pointer_control(page_cdp, control_x, control_y, "right")
        barrier_deadline = time.monotonic() + 3
        while time.monotonic() < barrier_deadline and not any(
            event.get("type") == "barrier" and event.get("phase") == "post-passive"
            for event in Site.control_events
        ):
            time.sleep(0.02)
        _, _, passive_page_events, passive_page_phase_barrier = (
            summarize_control_receipts(Site.control_events)
        )
        passive_pointer_stable = passive_pointer_unchanged(
            after_second_view, after_second_full, [700, 500]
        )
        details.update(
            {
                "positive_control_events": positive_events,
                "positive_control_key_events": positive_keys,
                "positive_control_source": "pinned_chromium_cdp",
                "page_focus_readback": page_state,
                "page_control_point": [control_x, control_y],
            }
        )
        after_local = pointer_position(env)
        if (
            after_local != [700, 500]
            or not passive_pointer_stable
            or bool(Site.submissions)
            or passive_page_events != 0
            or not passive_page_phase_barrier
            or passive_events
            or passive_keys
        ):
            raise RuntimeError("positive browser input control disagrees")
        if not positive_controls_pass(positive_events, positive_keys):
            raise RuntimeError("positive browser input controls were not observed")
        pre_action = viewer.snapshot(view_scope=lambda: contextlib.nullcontext(True))
        context = ssl.create_default_context(cafile=str(cert))
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
        )
        calls = []
        original_json = client._json

        def count_wire(*args: Any, **kwargs: Any) -> object:
            calls.append((args[0], args[1]))
            return original_json(*args, **kwargs)

        cast("_WireHook", client)._json = count_wire
        with store.native_input_scope(
            "admitted", expected_target=native_input_target()
        ) as admitted:
            after = client.action(
                kind="click",
                ref=ref,
                input_scope=lambda: contextlib.nullcontext(admitted),
            )
            with opener.open(origin + "/ledger", timeout=3) as response:
                ledger = response.read().decode()
            after_frame = viewer.snapshot(
                view_scope=lambda: contextlib.nullcontext(True)
            )
            end = time.monotonic() + 3
            while after_frame.sha256 == pre_action.sha256 and time.monotonic() < end:
                time.sleep(0.1)
                after_frame = viewer.snapshot(
                    view_scope=lambda: contextlib.nullcontext(True)
                )
        fixture.grant = replace(
            fixture.grant,
            effect=replace(fixture.grant.effect, deadline=fixture.now - 1.0),
        )
        before_expired = len(calls)
        try:
            client.action(
                kind="click",
                ref=ref,
                input_scope=lambda: cast("LeaseStore", store).native_input_scope(
                    "admitted", expected_target=native_input_target()
                ),
            )
        except Denied:
            expired_denied = True
        else:
            expired_denied = False
        # An uncertain handback must burn its epoch before any new native input.
        # The fixture fence is synthetic: the native checks below independently
        # verify that passive VNC traffic still cannot reach the X display.
        takeover_target = replace(
            native_target,
            binding=replace(native_target.binding, epoch=2, operation="transfer-2"),
        )
        fixture.grant = Transfer(takeover_target, "takeover", AGENT, HUMAN, 1, 20.0)
        if store.transfer("admitted") != "active":
            raise RuntimeError("synthetic native takeover not active")
        handback_target = replace(
            native_target,
            binding=replace(native_target.binding, epoch=3, operation="transfer-3"),
        )
        handback = Transfer(handback_target, "handback", HUMAN, AGENT, 2, 20.0)
        fixture.grant = handback
        original_fence = fixture.fence

        def uncertain_handback(transfer: Transfer, guard: Guard) -> NoReturn:
            original_fence(transfer, guard)
            raise TimeoutError("synthetic viewer closure outcome unknown")

        cast("_FixtureHook", fixture).fence = uncertain_handback
        try:
            store.transfer("admitted")
        except Denied:
            handback_timeout_denied = True
        else:
            handback_timeout_denied = False
        finally:
            cast("_FixtureHook", fixture).fence = original_fence
        store.close()
        store = fixture.store()
        fixture.grant = PassiveStatus(handback_target, 20.0)
        handback_phase = store.status("admitted").phase
        pending_passive_frame = viewer.snapshot(
            view_scope=lambda: cast("LeaseStore", store).native_passive_scope(
                "admitted"
            )
        )
        before_handback_wire = len(calls)
        handback_input_denials = []
        for holder, epoch in ((AGENT, 3), (HUMAN, 2)):
            ticket = fixture.input(holder, epoch)
            fixture.grant = replace(
                ticket,
                effect=replace(
                    ticket.effect,
                    target=replace(
                        native_target,
                        binding=replace(
                            native_target.binding, epoch=epoch, operation="command"
                        ),
                    ),
                ),
            )
            try:
                client.action(
                    kind="click",
                    ref=ref,
                    input_scope=lambda: cast("LeaseStore", store).native_input_scope(
                        "admitted", expected_target=native_input_target(epoch)
                    ),
                )
            except Denied:
                handback_input_denials.append(True)
            else:
                handback_input_denials.append(False)
        handback_pointer_before = pointer_position(env)
        input_attempt(b"viewpass", 55, 55)
        input_attempt(b"fullpass", 60, 60)
        handback_pointer_after = pointer_position(env)
        if (
            not handback_timeout_denied
            or handback_phase != "pending"
            or handback_input_denials != [True, True]
            or len(calls) != before_handback_wire
            or not passive_pointer_unchanged(
                handback_pointer_before, handback_pointer_after, [700, 500]
            )
            or Site.submissions != 1
        ):
            raise RuntimeError("uncertain handback admitted native input")
        details = {
            "status": "linked_headed_submission_passed",
            "schema": "runspindle.browser.linked-native-probe.v3",
            "source_head": os.environ.get("REVIEWED_HEAD"),
            "pinchtab_sha256": PINCH_SHA,
            "kasmvnc_sha256": KASM_SHA,
            "chromium_sha256": digest("/usr/lib/chromium/chromium"),
            "certutil_sha256": digest("/test-deps/certutil"),
            "pinchtab_adapter_sha256": digest(
                Path("/source/browser_runtime/pinchtab_native.py")
            ),
            "kasmvnc_adapter_sha256": digest(
                Path("/source/browser_runtime/kasmvnc_native.py")
            ),
            "probe_sha256": digest("/probe.py"),
            "initial_frame": initial.sha256,
            "headed_frame": headed.sha256,
            "frame_changed": initial.sha256 != headed.sha256,
            "pre_action_frame": pre_action.sha256,
            "after_frame": after_frame.sha256,
            "action_frame_changed": after_frame.sha256 != pre_action.sha256,
            "tab_id": tab_id,
            "focused_tab_id": focused_tab_id,
            "focused_tab_url": target_info["url"],
            "focused_fixture_frame_sha256": headed.sha256,
            "after_url": after.url,
            "origin": origin,
            "ledger": ledger,
            "submissions": Site.submissions,
            "passive_pointer": [before_pointer, after_view, after_full],
            "passive_input_events": passive_events,
            "passive_key_events": passive_keys,
            "passive_page_input_events": passive_page_events,
            "passive_page_phase_barrier": passive_page_phase_barrier,
            "positive_control_events": positive_events,
            "positive_control_key_events": positive_keys,
            "local_pointer_after": after_local,
            "observed_window_id": window_id,
            "expired_input_denied": expired_denied,
            "expired_wire_requests": len(calls) - before_expired,
            "synthetic_handback_timeout_denied": handback_timeout_denied,
            "synthetic_handback_phase_after_reopen": handback_phase,
            "pending_passive_view": "admitted",
            "pending_passive_frame_sha256": pending_passive_frame.sha256,
            "synthetic_handback_input_denials": handback_input_denials,
            "synthetic_handback_wire_requests": len(calls) - before_handback_wire,
            "handback_passive_pointer": [
                handback_pointer_before,
                handback_pointer_after,
            ],
            "instance_mode": current.get("mode"),
            "instance_headless": current.get("headless"),
            "headed_chromium_count": sum(
                p["display"] and not p["headless"] for p in chromium
            ),
            "kasm_starttime": binding.starttime,
            "kasm_listener_inode": binding.listener_inode,
            "pinchtab_starttime": pinch_binding.starttime,
            "pinchtab_listener_inode": pinch_binding.listener_inode,
            "action_posts": sum(method == "POST" for method, _ in calls),
        }
        if (
            not details["frame_changed"]
            or not details["action_frame_changed"]
            or not any(p["display"] and not p["headless"] for p in chromium)
            or ledger != "1"
            or Site.submissions != 1
            or after.url != origin + "/confirmation"
            or not expired_denied
            or len(calls) != before_expired
        ):
            raise RuntimeError("linked headed submission disagrees")
        store.close()
        store = None
        first_exit = stop(pinch)
        pinch = None
        pinch_log.close()
        if first_exit != 0:
            raise RuntimeError("initial PinchTab teardown failed")
        restarted_log = (BASE / "pinchtab-restart.log").open("xb")
        restarted = subprocess.Popen(
            [
                "/test-deps/pinchtab",
                "server",
                "--bind",
                "127.0.0.1",
                "--port",
                "9867",
                "--headed",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=restarted_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        owned_pids.append(restarted.pid)
        owned_groups.append(os.getpgid(restarted.pid))
        for _ in range(100):
            if restarted.poll() is not None:
                raise RuntimeError("restarted PinchTab exited")
            try:
                if api("/health").get("status") == "ok":
                    break
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("restarted PinchTab not ready")
        second_generation = f"pinchtab-{restarted.pid}-{Path(f'/proc/{restarted.pid}/stat').read_text().rsplit(') ', 1)[1].split()[19]}"
        if second_generation == generation:
            raise RuntimeError("PinchTab generation unchanged")
        original_connect = http.client.HTTPConnection.connect

        def forbidden_connect(_connection: http.client.HTTPConnection) -> NoReturn:
            raise RuntimeError("stale transport reached HTTP connection")

        cast("_ConnectionHook", http.client.HTTPConnection).connect = forbidden_connect
        try:
            try:
                client.observe()
            except NativeDenied:
                transport_restart_denied = True
            else:
                raise RuntimeError("stale transport accepted replacement")
        finally:
            cast(
                "_ConnectionHook", http.client.HTTPConnection
            ).connect = original_connect
        fixture.observed = replace(native_target, native_session=second_generation)
        fixture.now = 10.0
        store = fixture.store()
        with sqlite3.connect(
            f"file:{lease_dir / 'leases.sqlite'}?mode=ro", uri=True
        ) as readback:
            restarted_handback_phase = readback.execute(
                "SELECT phase FROM leases WHERE browser=?", (instance["id"],)
            ).fetchone()
        if restarted_handback_phase != ("pending",):
            raise RuntimeError("uncertain handback changed after restart")
        before_stale = len(calls)
        try:
            client.action(
                kind="click",
                ref=ref,
                input_scope=lambda: store.native_input_scope(
                    "admitted", expected_target=native_input_target()
                ),
            )
        except Denied:
            stale_denied = True
        else:
            stale_denied = False
        if not stale_denied or len(calls) != before_stale or Site.submissions != 1:
            raise RuntimeError("stale input escaped restart fence")
        details.update(
            {
                "initial_pinchtab_exit": first_exit,
                "restarted_generation": second_generation,
                "synthetic_handback_phase_after_restart": restarted_handback_phase[0],
                "transport_restart_denied_without_connect": transport_restart_denied,
                "stale_input_denied": stale_denied,
                "stale_wire_requests": len(calls) - before_stale,
            }
        )
        qualified = True
    finally:
        active_error = sys.exc_info()[0] is not None
        cleanup_errors = []
        for name, callback in (
            ("page_cdp", lambda: page_cdp.close() if page_cdp is not None else None),
            ("store", lambda: store.close() if store is not None else None),
            ("watcher", lambda: stop(watcher) if watcher is not None else None),
            ("pinchtab", lambda: stop(pinch)),
            ("restarted_pinchtab", lambda: stop(restarted)),
            ("kasm", lambda: stop(kasm)),
            (
                "site",
                lambda: (
                    cast(Callable[[], object], site.shutdown)(),
                    cast(Callable[[], object], site.server_close)(),
                    cast("_CleanupThread", thread).join(timeout=3),
                )
                if site is not None
                else None,
            ),
        ):
            try:
                details[name + "_exit"] = callback()
            except BaseException:
                cleanup_errors.append(name)
        for stream in (watcher_log, pinch_log, restarted_log, kasm_log):
            if stream is not None:
                stream.close()
        details["site_thread_stopped"] = thread is None or not thread.is_alive()
        try:
            details["post_teardown_processes_absent"] = (
                not any(process_alive(pid) for pid in owned_pids)
                and not any(
                    process_identity_alive(pid, started)
                    for pid, started in chromium_identities
                )
                and not process_group_alive(set(owned_groups))
                and not headed_chromium_alive()
            )
        except (OSError, ValueError, RuntimeError):
            details["post_teardown_processes_absent"] = False
            cleanup_errors.append("post_teardown_process_inventory")
        try:
            listener_ports = [5997, 9867]
            if site is not None:
                listener_ports.append(site.server_port)
            details["post_teardown_listeners_absent"] = not any(
                port_accepting(port) for port in listener_ports
            )
        except OSError:
            details["post_teardown_listeners_absent"] = False
            cleanup_errors.append("post_teardown_listener_inventory")
        details["post_teardown_x_socket_absent"] = not Path(
            "/tmp/.X11-unix/X199"
        ).exists()
        details["cleanup_errors"] = cleanup_errors
        details["status"] = (
            "linked_headed_submission_passed"
            if qualified
            and not cleanup_errors
            and details["kasm_exit"] == 0
            and details["restarted_pinchtab_exit"] == 0
            and details["site_thread_stopped"]
            and details["post_teardown_processes_absent"]
            and details["post_teardown_listeners_absent"]
            and details["post_teardown_x_socket_absent"]
            else "blocked"
        )
        (BASE / "result.json").write_text(
            json.dumps(details, sort_keys=True, indent=2) + "\n"
        )
        if details["status"] != "linked_headed_submission_passed" and not active_error:
            raise RuntimeError("linked probe cleanup incomplete")
    print(json.dumps(details, sort_keys=True))


if __name__ == "__main__":
    main()
