import contextlib
import hashlib
import http.client
import http.server
import json
import os
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import replace
from io import BufferedWriter
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, Protocol, cast

sys.path.insert(0, "/source")
from browser_runtime.control_leases import Transfer
from browser_runtime.credentials import Observation, Target
from browser_runtime.effects import Denied
from browser_runtime.pinchtab_native import (
    NativeDenied,
    PinchTabNative,
    PinchTabServerBinding,
    _TransientNavigation,
)
from tests.test_control_leases import AGENT, ControlFixture
from tests.test_guarded_effects import TARGET

# The probe temporarily installs callbacks on these specific objects.
# Describe the writable hooks separately from the regular bound methods.
if TYPE_CHECKING:
    from browser_runtime.control_leases import LeaseStore

    class _WireHook(Protocol):
        _json: Callable[..., object]

    class _ConnectionHook(Protocol):
        connect: Callable[[http.client.HTTPConnection], None]

    class _FixtureHook(Protocol):
        observe: Callable[[], Observation]


if os.geteuid() == 0:
    raise RuntimeError("unprivileged native probe required")
interfaces = {
    line.split(":", 1)[0].strip()
    for line in Path("/proc/self/net/dev").read_text().splitlines()
    if ":" in line
}
if interfaces != {"lo"}:
    raise RuntimeError("loopback-only native probe required")
if (
    hashlib.sha256(Path("/test-deps/pinchtab").read_bytes()).hexdigest()
    != "9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842"
):
    raise RuntimeError("PinchTab executable pin changed")

base = Path("/evidence")
home = base / "home"
home.mkdir()
os.environ["HOME"] = str(home)
os.environ["PINCHTAB_CONFIG"] = str(base / "config.json")
token = "synthetic-native-conformance-token"

cfg = base / "openssl.cnf"
cfg.write_text(
    "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyCertSign\n"
)
cert, key = base / "cert.pem", base / "key.pem"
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
        str(cfg),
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
        "native-fixture",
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


class Site(http.server.BaseHTTPRequestHandler):
    submissions = 0

    def log_message(self, *_: object) -> None:
        pass

    def send(self, status: int, body: bytes = b"", location: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self.send(
                200,
                b'<html><body><form action="/submit" method="post"><button type="submit">Submit fixture</button></form></body></html>',
            )
        elif self.path == "/confirmation":
            self.send(200, b"<html><body>Confirmed</body></html>")
        elif self.path == "/ledger":
            self.send(200, str(type(self).submissions).encode())
        else:
            self.send(404)

    def do_POST(self) -> None:
        if self.path == "/submit":
            type(self).submissions += 1
            self.send(303, location="/confirmation")
        else:
            self.send(404)


site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
site.socket = context.wrap_socket(site.socket, server_side=True)
thread = threading.Thread(target=site.serve_forever, daemon=True)
thread.start()
origin = f"https://127.0.0.1:{site.server_port}"
config = {
    "configVersion": "0.8.0",
    "server": {
        "port": "9867",
        "bind": "127.0.0.1",
        "token": token,
        "stateDir": str(base / "state"),
    },
    "browser": {"binary": "/usr/lib/chromium/chromium"},
    "instanceDefaults": {"mode": "headless"},
}
Path(os.environ["PINCHTAB_CONFIG"]).write_text(json.dumps(config))


def start_server(log_name: str) -> tuple[subprocess.Popen[bytes], BufferedWriter]:
    log = (base / log_name).open("xb")
    process = subprocess.Popen(
        ["/test-deps/pinchtab", "server", "--bind", "127.0.0.1", "--port", "9867"],
        env=os.environ.copy(),
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    return process, log


def stop_server(process: subprocess.Popen[bytes]) -> int | None:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)
    return process.returncode


def process_generation(process: subprocess.Popen[bytes]) -> str:
    if process.poll() is not None:
        raise RuntimeError("PinchTab process is not running")
    stat_fields = (
        Path(f"/proc/{process.pid}/stat").read_text().rsplit(") ", 1)[1].split()
    )
    return f"pinchtab-{process.pid}-{stat_fields[19]}"


server, server_log = start_server("pinchtab-server.log")
restarted_server = None
restarted_log = None
store = None
initial_exit = None
restarted_exit = None
qualified = False


def api(path: str, method: str = "GET", body: dict[str, object] | None = None) -> Any:
    # Raw JSON has no guaranteed mapping shape at the decode boundary.
    raw = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        "http://127.0.0.1:9867" + path,
        data=raw,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=3) as resp:
        return json.loads(resp.read(1 << 20))


try:
    end = time.monotonic() + 10
    while True:
        try:
            health = api("/health")
            break
        except (urllib.error.URLError, TimeoutError):
            if time.monotonic() > end:
                raise
            time.sleep(0.1)
    if health.get("status") != "ok":
        raise RuntimeError("PinchTab server did not report healthy")
    profile = api("/profiles", method="POST", body={"name": "native-fixture"})
    instance = api(
        "/instances/start",
        method="POST",
        body={"profileId": profile["id"], "mode": "headless"},
    )
    end = time.monotonic() + 45
    while True:
        current = api("/instances/" + instance["id"])
        if current.get("status") == "running":
            break
        if current.get("status") == "error" or time.monotonic() > end:
            req = urllib.request.Request(
                "http://127.0.0.1:9867/instances/" + instance["id"] + "/logs",
                headers={"Authorization": "Bearer " + token},
            )
            try:
                with urllib.request.urlopen(req, timeout=2) as response:
                    (base / "instance.log").write_bytes(response.read(1 << 20))
            except urllib.error.URLError:
                pass
            raise RuntimeError(
                "instance did not become running: " + str(current.get("status"))
            )
        time.sleep(0.5)
    tab = api(
        "/instances/" + instance["id"] + "/tabs/open",
        method="POST",
        body={"url": origin},
    )
    tab_id = tab["tabId"]
    binding = PinchTabServerBinding.attest(
        pid=server.pid,
        host="127.0.0.1",
        port=9867,
        executable_sha256="9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842",
    )
    client = PinchTabNative(
        host="127.0.0.1",
        port=9867,
        token=token,
        instance_id=instance["id"],
        profile_id=profile["id"],
        tab_id=tab_id,
        expected_origin=origin,
        server_binding=binding,
    )
    wire_actions: list[object] = []
    wire_requests = []
    original_json = client._json

    def capture_action(*args: Any, **kwargs: Any) -> object:
        wire_requests.append((args[0], args[1]))
        result = original_json(*args, **kwargs)
        if args[0] == "POST":
            wire_actions.append(result)
        return result

    cast("_WireHook", client)._json = capture_action
    observed = client.observe()
    snapshot = api("/tabs/" + tab_id + "/snapshot")
    buttons = [
        n
        for n in snapshot["nodes"]
        if n.get("role") == "button" and n.get("name") == "Submit fixture"
    ]
    if observed.url != origin + "/" or len(buttons) != 1:
        raise RuntimeError("bound native button observation unavailable")
    ref = buttons[0]["ref"]
    first_generation = process_generation(server)
    lease_dir = base / "synthetic-lease"
    lease_dir.mkdir()
    fixture = ControlFixture(lease_dir)
    cast("_FixtureHook", fixture).observe = lambda: Observation(
        fixture.observed, fixture.now
    )
    native_target = replace(
        TARGET,
        binding=replace(
            TARGET.binding, browser=instance["id"], tab=tab_id, origin=origin
        ),
        native_session=first_generation,
        frame=tab_id,
        frame_origin=origin,
    )

    def native_input_target(epoch: int = 1) -> Target:
        return replace(
            native_target,
            binding=replace(native_target.binding, epoch=epoch, operation="command"),
        )

    fixture.observed = native_target
    fixture.grant = Transfer(native_target, "initialize", None, AGENT, 0, 20.0)
    store = fixture.store()
    if store.transfer("admitted") != "active":
        raise RuntimeError("synthetic durable native lease was not initialized")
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
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(
            context=ssl.create_default_context(cafile=str(cert))
        ),
    )
    # Hold the durable input writer through the native action and independent
    # fixture readback, so transfer cannot interleave before effect closure.
    with store.native_input_scope(
        "admitted", expected_target=native_input_target()
    ) as admitted:
        after = client.action(
            kind="click", ref=ref, input_scope=lambda: contextlib.nullcontext(admitted)
        )
        end = time.monotonic() + 3
        while True:
            with opener.open(origin + "/ledger", timeout=2) as response:
                ledger = response.read().decode()
            if ledger == "1" and after.url == origin + "/confirmation":
                break
            if time.monotonic() > end:
                break
            time.sleep(0.05)
            try:
                after = client.observe()
            except _TransientNavigation:
                # The fresh tab inventory and snapshot can straddle navigation.
                # This is read-only; the action is never replayed.
                pass
    # Capture precedes validation. Only a successful action has already
    # checked that the intercepted POST result is a dictionary.
    if (
        after.url != origin + "/confirmation"
        or ledger != "1"
        or Site.submissions != 1
        or len(wire_actions) != 1
        or cast(dict[str, object], wire_actions[0]).get("success") is not True
    ):
        raise RuntimeError(
            "independent native fixture readback disagrees: "
            + json.dumps(
                {
                    "after_url": after.url,
                    "expected_url": origin + "/confirmation",
                    "ledger": ledger,
                    "submissions": Site.submissions,
                    "action_count": len(wire_actions),
                    "action_success": cast(dict[str, object], wire_actions[0]).get(
                        "success"
                    )
                    if wire_actions
                    else None,
                },
                sort_keys=True,
            )
        )
    fixture.now = 20.0
    requests_before_expiry = len(wire_requests)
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
    expired_wire_requests = len(wire_requests) - requests_before_expiry
    fixture.now = 10.0
    if not expired_denied or expired_wire_requests != 0 or Site.submissions != 1:
        raise RuntimeError("expired native input escaped lease fence")
    store.close()
    store = None
    initial_exit = stop_server(server)
    server_log.close()
    if initial_exit != 0:
        raise RuntimeError("initial PinchTab server did not stop cleanly")
    restarted_server, restarted_log = start_server("pinchtab-restart-server.log")
    end = time.monotonic() + 10
    while True:
        try:
            if api("/health").get("status") == "ok":
                break
        except (urllib.error.URLError, TimeoutError):
            pass
        if restarted_server.poll() is not None or time.monotonic() > end:
            raise RuntimeError("restarted PinchTab server did not become healthy")
        time.sleep(0.1)
    second_generation = process_generation(restarted_server)
    if second_generation == first_generation:
        raise RuntimeError("native process generation did not change")
    original_connect = http.client.HTTPConnection.connect

    def forbidden_connect(_self: http.client.HTTPConnection) -> NoReturn:
        raise RuntimeError("stale transport reached HTTP connection")

    cast("_ConnectionHook", http.client.HTTPConnection).connect = forbidden_connect
    try:
        try:
            client.observe()
        except NativeDenied:
            transport_restart_denied_without_connect = True
        else:
            raise RuntimeError("PinchTab endpoint swap escaped transport binding")
    finally:
        cast("_ConnectionHook", http.client.HTTPConnection).connect = original_connect
    fixture.observed = replace(native_target, native_session=second_generation)
    store = fixture.store()
    requests_before_stale = len(wire_requests)
    try:
        client.action(
            kind="click",
            ref=ref,
            input_scope=lambda: cast("LeaseStore", store).native_input_scope(
                "admitted", expected_target=native_input_target()
            ),
        )
    except Denied:
        stale_denied = True
    else:
        stale_denied = False
    stale_wire_requests = len(wire_requests) - requests_before_stale
    if not stale_denied or stale_wire_requests != 0 or Site.submissions != 1:
        raise RuntimeError("stale native input escaped restart fence")
    qualified = True
finally:
    if store is not None:
        store.close()
    initial_exit = stop_server(server)
    if restarted_server is not None:
        restarted_exit = stop_server(restarted_server)
        cast(BufferedWriter, restarted_log).close()
    server_log.close()
    site.shutdown()
    site.server_close()
    thread.join(timeout=3)
    if (
        qualified
        and initial_exit == 0
        and restarted_exit == 0
        and not thread.is_alive()
    ):
        receipt = {
            "schema": "runspindle.browser.pinchtab-native-probe.v2",
            "status": "transport_readback_restart_fence_passed",
            "source_head": os.environ.get("REVIEWED_HEAD"),
            "pinchtab_source": "a62662027f233444c579c29fbe42ad90df0d5bc7",
            "pinchtab_sha256": hashlib.sha256(
                Path("/test-deps/pinchtab").read_bytes()
            ).hexdigest(),
            "chromium_sha256": hashlib.sha256(
                Path("/usr/lib/chromium/chromium").read_bytes()
            ).hexdigest(),
            "certutil_sha256": hashlib.sha256(
                Path("/test-deps/certutil").read_bytes()
            ).hexdigest(),
            "bwrap_sha256": hashlib.sha256(
                Path("/usr/bin/bwrap").read_bytes()
            ).hexdigest(),
            "adapter_sha256": hashlib.sha256(
                Path("/source/browser_runtime/pinchtab_native.py").read_bytes()
            ).hexdigest(),
            "probe_sha256": hashlib.sha256(Path("/probe.py").read_bytes()).hexdigest(),
            "instance_id": instance["id"],
            "tab_id": tab_id,
            "origin": origin,
            "after_url": after.url,
            "submission_count": Site.submissions,
            "action_count": len(wire_actions),
            "server_exit": initial_exit,
            "restarted_server_exit": restarted_exit,
            "site_thread_stopped": True,
            "server_log": "pinchtab-server.log",
            "restarted_server_log": "pinchtab-restart-server.log",
            "first_process_generation": first_generation,
            "restarted_process_generation": second_generation,
            "stale_input_denied": stale_denied,
            "stale_wire_requests": stale_wire_requests,
            "transport_restart_denied_without_connect": transport_restart_denied_without_connect,
            "server_listener_inode": binding.listener_inode,
            "server_starttime": binding.starttime,
            "expired_input_denied": expired_denied,
            "expired_wire_requests": expired_wire_requests,
            "scope": "native transport, independent synthetic fixture readback, and process-backed synthetic lease restart fence only",
        }
        (base / "receipt.json").write_text(
            json.dumps(receipt, sort_keys=True, indent=2) + "\n"
        )
    print(
        json.dumps(
            {
                "qualified": qualified,
                "server_exit": initial_exit,
                "restarted_server_exit": restarted_exit,
                "site_thread_stopped": not thread.is_alive(),
                "evidence": str(base),
            },
            sort_keys=True,
        ),
        flush=True,
    )
