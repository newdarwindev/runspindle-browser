"""Disposable upstream fixtures, not Browser production services or storage.

Only the explicit isolated E2E worker starts these objects. No host trust/config
changes: TLS trust, native profile, NSS database and OpenBao HOME are temporary.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from browser_runtime.autosave import Login
from browser_runtime.credentials import Grant
from browser_runtime.openbao import HTTPS, pairs
from tools.browser_cdp import DevTools

BAO_SHA256 = "9c5f36287c673f386e1533e9c044169a248e4ee50dd54810fa766e95bd41b788"
CHROMIUM_PINS = {
    "32a85cb0cf284adc64c04c4059a9416750b0143488f3d623f0efad81a4aee9e1": "156.0.8078.47",
    "ce1ff960ce428a4a88b1b1c38516bdf1954a57fc24036161b7a0d8d0f8aec511": "156.0.8078.79",
}
TOKEN = "synthetic-account-e2e-root-only"
SUPERVISOR = """import json,os,selectors,signal,subprocess,sys,time
child=subprocess.Popen(json.loads(sys.argv[1]),stdin=subprocess.DEVNULL,close_fds=True)
watch=selectors.DefaultSelector();watch.register(sys.stdin,selectors.EVENT_READ)
end=time.monotonic()+90
try:
 while time.monotonic()<end:
  if os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None: break
  if watch.select(.05) and not os.read(sys.stdin.fileno(),1): break
finally: os.killpg(os.getpgrp(),signal.SIGKILL)
"""


def require(
    value: object, message: str = "isolated account fixture unavailable"
) -> None:
    if not value:
        raise RuntimeError(message)


def isolated() -> None:
    require(os.environ.get("RUNSPINDLE_ACCOUNT_E2E") == "1")
    require(os.geteuid() != 0)
    interfaces = {
        line.split(":", 1)[0].strip()
        for line in Path("/proc/self/net/dev").read_text().splitlines()
        if ":" in line
    }
    require(interfaces == {"lo"}, "loopback-only isolated worker required")


def qualify(bao: str | Path, chromium: str | Path) -> None:
    isolated()
    require(
        hashlib.sha256(Path(bao).read_bytes()).hexdigest() == BAO_SHA256,
        "OpenBao executable pin mismatch",
    )
    require(
        hashlib.sha256(Path(chromium).read_bytes()).hexdigest() in CHROMIUM_PINS,
        "Chromium executable pin mismatch",
    )


def reserve_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return cast(tuple[str, int], sock.getsockname())[1]


def spawn(argv: list[str], home: Path) -> subprocess.Popen[bytes]:
    # A parent-held pipe and fixed deadline kill the complete process group even
    # if the test worker crashes. No inherited credentials, proxies or HOME.
    return subprocess.Popen(
        ["/usr/bin/python3", "-I", "-B", "-c", SUPERVISOR, json.dumps(argv)],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env={"PATH": os.defpath, "HOME": str(home), "LANG": "C.UTF-8"},
    )


def stop(process: subprocess.Popen[bytes] | None) -> None:
    if process is None:
        return
    if process.stdin:
        process.stdin.close()
    # Do not reap leader before killing its group: retain its PID ownership.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def until(probe: Callable[[], object], timeout: float = 8) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if probe():
                return
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(0.04)
    raise RuntimeError("fixture startup/readback unavailable")


class OpenBaoFixture:
    def __init__(self, executable: str | Path) -> None:
        self.executable = executable
        self.process: subprocess.Popen[bytes] | None = None
        self.directory: Path | None = None

    def __enter__(self) -> OpenBaoFixture:
        isolated()
        require(
            hashlib.sha256(Path(self.executable).read_bytes()).hexdigest() == BAO_SHA256
        )
        self.directory = Path(tempfile.mkdtemp(prefix="account-bao-"))
        self.home = self.directory
        self.origin = f"https://127.0.0.1:{reserve_port()}"
        self.ca = self.home / "vault-ca.pem"
        try:
            self.process = spawn(
                [
                    str(self.executable),
                    "server",
                    "-dev",
                    "-dev-tls",
                    "-dev-root-token-id=" + TOKEN,
                    "-dev-listen-address=" + self.origin.removeprefix("https://"),
                    "-dev-tls-cert-dir=" + str(self.home),
                ],
                self.home,
            )
            until(lambda: self.ca.is_file())
            self.context = ssl.create_default_context(cafile=str(self.ca))
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=self.context),
            )

            def healthy() -> bool:
                with opener.open(self.origin + "/v1/sys/health", timeout=1) as response:
                    return bool(response.status == 200)

            until(healthy)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *args: object) -> None:
        # On uncertain stop, keep the fixture directory for controlled cleanup.
        # A Path has no auto-cleaning finalizer; do not delete beneath a process.
        stop(self.process)
        self.process = None
        if self.directory:
            shutil.rmtree(self.directory)
            self.directory = None

    def transport(self) -> HTTPS:
        # Fixture trust is per-client, never installed in host/system trust.
        return HTTPS(self.origin, tls_context=self.context)


class AccountSite:
    """A target site's ephemeral verifier/session/action state, not Browser data."""

    def __init__(self, certificate: str | Path, key: str | Path) -> None:
        self.accounts: dict[str, tuple[bytes, bytes]] = {}
        self.sessions: dict[str, tuple[str, str]] = {}
        self.attempts: set[str] = set()
        self.attempt_lock = threading.Lock()
        self.actions: dict[str, str] = {}
        self.action_lock = threading.Lock()
        self.approved_action: tuple[str, str] | None = None
        self.action_effects = 0
        self.login_attempts = 0
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def send(self, status: int, body: bytes = b"", **headers: str) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; form-action 'self'; connect-src 'self'",
                )
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.end_headers()
                self.wfile.write(body)

            def session(self) -> tuple[str, str] | None:
                raw = self.headers.get("Cookie", "")
                fields = dict(
                    pair.strip().split("=", 1) for pair in raw.split(";") if "=" in pair
                )
                session = fields.get("session")
                return None if session is None else site.sessions.get(session)

            def user(self) -> str | None:
                session = self.session()
                return None if session is None else session[0]

            def do_GET(self) -> None:
                if self.path in ("/register", "/login"):
                    page = self.path[1:]
                    attempt_input = ""
                    if page == "login":
                        attempt = secrets.token_hex(24)
                        with site.attempt_lock:
                            site.attempts.add(attempt)
                        attempt_input = (
                            f'<input name="attempt" type="hidden" value="{attempt}">'
                        )
                    self.send(
                        200,
                        (
                            f'<body data-page="{page}"><form method="post" action="/{page}">'
                            '<input name="username" autocomplete="username">'
                            '<input name="password" type="password" autocomplete="current-password">'
                            f"{attempt_input}"
                            "<button>Continue</button></form></body>"
                        ).encode(),
                    )
                elif self.path == "/private":
                    user = self.user()
                    self.send(
                        200 if user else 401,
                        (
                            '<body data-page="private">Signed in</body>'
                            if user
                            else '<body data-page="denied">Not signed in</body>'
                        ).encode(),
                    )
                elif self.path == "/whoami":
                    session = self.session()
                    user, session_attempt = (None, None) if session is None else session
                    self.send(
                        200,
                        json.dumps({"user": user, "attempt": session_attempt}).encode(),
                    )
                elif self.path.startswith("/readback?operation="):
                    operation = self.path.split("=", 1)[1]
                    user = self.user()
                    with site.action_lock:
                        confirmed = bool(user and site.actions.get(operation) == user)
                    self.send(200, json.dumps({"confirmed": confirmed}).encode())
                else:
                    self.send(404)

            def do_POST(self) -> None:
                if self.headers.get("Origin") != site.origin:
                    self.send(403)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    require(0 < size <= 32768)
                    values = urllib.parse.parse_qs(
                        self.rfile.read(size).decode(), strict_parsing=True
                    )
                    require(all(len(v) == 1 for v in values.values()))
                    if self.path in ("/register", "/login"):
                        attempt = ""
                        if self.path == "/login":
                            attempt = values.pop("attempt", [""])[0]
                            with site.attempt_lock:
                                require(attempt in site.attempts)
                                site.attempts.remove(attempt)
                        require(set(values) == {"username", "password"})
                        username, password = (
                            values["username"][0],
                            values["password"][0],
                        )
                        require(0 < len(username) <= 128 and 0 < len(password) <= 16384)
                        if self.path == "/register":
                            require(username not in site.accounts)
                            salt = secrets.token_bytes(16)
                            site.accounts[username] = (
                                salt,
                                hashlib.pbkdf2_hmac(
                                    "sha256", password.encode(), salt, 10000
                                ),
                            )
                            self.send(303, Location="/login")
                        else:
                            site.login_attempts += 1
                            salt, wanted = site.accounts.get(username, (b"", b""))
                            actual = hashlib.pbkdf2_hmac(
                                "sha256", password.encode(), salt, 10000
                            )
                            if not secrets.compare_digest(actual, wanted):
                                self.send(
                                    403, b'<body data-page="failed">Login failed</body>'
                                )
                                return
                            cookie = secrets.token_hex(24)
                            site.sessions[cookie] = (username, attempt)
                            self.send(
                                303,
                                Location="/private",
                                Set_Cookie=f"session={cookie}; Secure; HttpOnly; SameSite=Strict; Path=/",
                            )
                    elif self.path == "/action":
                        user = self.user()
                        if set(values) != {"operation"} or user is None:
                            raise RuntimeError("isolated account fixture unavailable")
                        operation = values["operation"][0]
                        require(0 < len(operation) <= 128)
                        with site.action_lock:
                            allowed = (
                                site.approved_action == (user, operation)
                                and operation not in site.actions
                            )
                            if allowed:
                                site.approved_action = None
                                site.actions[operation] = user
                                site.action_effects += 1
                        if not allowed:
                            self.send(403)
                            return
                        self.send(200, b"accepted")
                    else:
                        self.send(404)
                except (ValueError, RuntimeError):
                    self.send(400)

        class BoundedServer(http.server.ThreadingHTTPServer):
            daemon_threads = False
            block_on_close = True

            def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
                connection, address = cast(
                    tuple[socket.socket, tuple[str, int]], super().get_request()
                )
                connection.settimeout(2)
                return connection, address

        isolated()
        self.server = BoundedServer(("127.0.0.1", 0), Handler)
        self.origin = f"https://127.0.0.1:{self.server.server_port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def approve_action(self, user: str, operation: str) -> None:
        with self.action_lock:
            require(user in self.accounts and self.approved_action is None)
            require(0 < len(operation) <= 128 and operation not in self.actions)
            self.approved_action = (user, operation)

    def __enter__(self) -> AccountSite:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        require(not self.thread.is_alive(), "site cleanup incomplete")


class AccountBrowser:
    """Fresh sandboxed Chromium profile with only fixture-local CA trust."""

    def __init__(self, executable: str | Path, ca: str | Path) -> None:
        self.executable, self.ca = executable, ca
        self.process: subprocess.Popen[bytes] | None = None
        self.directory: Path | None = None
        self.client: DevTools | None = None

    def __enter__(self) -> AccountBrowser:
        isolated()
        require(
            hashlib.sha256(Path(self.executable).read_bytes()).hexdigest()
            in CHROMIUM_PINS
        )
        self.directory = Path(tempfile.mkdtemp(prefix="account-chromium-"))
        home = self.directory
        try:
            nss = home / ".pki" / "nssdb"
            nss.mkdir(parents=True)
            # Only this disposable HOME's NSS DB is changed, not the host's.
            subprocess.run(
                [
                    "/usr/bin/certutil",
                    "-N",
                    "--empty-password",
                    "-d",
                    "sql:" + str(nss),
                ],
                check=True,
                timeout=5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [
                    "/usr/bin/certutil",
                    "-A",
                    "-d",
                    "sql:" + str(nss),
                    "-n",
                    "synthetic-account-ca",
                    "-t",
                    "C,,",
                    "-i",
                    str(self.ca),
                ],
                check=True,
                timeout=5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            profile = home / "profile"
            (profile / "Default").mkdir(parents=True)
            (profile / "Default" / "Preferences").write_text(
                json.dumps(
                    {
                        "credentials_enable_service": False,
                        "profile": {"password_manager_enabled": False},
                    }
                )
            )
            args = [
                str(self.executable),
                "--headless=new",
                "--no-first-run",
                "--disable-gpu",
                "--disable-background-networking",
                "--disable-extensions",
                "--disable-default-apps",
                "--disable-sync",
                "--no-proxy-server",
                "--disable-breakpad",
                "--disable-crash-reporter",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--remote-debugging-port=0",
                "--remote-debugging-address=127.0.0.1",
                "--user-data-dir=" + str(profile),
                "about:blank",
            ]
            self.process = spawn(args, home)
            port_file = profile / "DevToolsActivePort"
            until(port_file.is_file)
            raw = port_file.read_bytes()
            require(len(raw) <= 1024)
            port = int(raw.splitlines()[0])
            require(0 < port < 65536)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(
                f"http://127.0.0.1:{port}/json/list", timeout=2
            ) as response:
                data = response.read(16385)
            require(len(data) <= 16384)
            pages = [p for p in json.loads(data) if p.get("type") == "page"]
            require(len(pages) == 1)
            address = pages[0]["webSocketDebuggerUrl"]
            url = urllib.parse.urlsplit(address)
            require(
                url.scheme == "ws"
                and url.hostname == "127.0.0.1"
                and url.port == port
                and url.username is None
                and url.password is None
                and not url.query
                and not url.fragment
            )
            self.client = DevTools(address)
            self.client.call("Page.enable")
            self.client.call("Runtime.enable")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *args: object) -> None:
        close_error = False
        try:
            if self.client:
                self.client.close()
        except BaseException:
            close_error = True
        # Stop must be confirmed before profile removal. If it raises, retain
        # the directory and process reference; never auto-delete in a finalizer.
        stop(self.process)
        self.client, self.process = None, None
        if self.directory:
            shutil.rmtree(self.directory)
            self.directory = None
        require(not close_error, "browser connection cleanup failed")

    def connected_client(self) -> DevTools:
        client = self.client
        if client is None:
            raise RuntimeError("isolated account fixture unavailable")
        return client

    def evaluate(self, expression: str) -> Any:
        result = self.connected_client().call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
        )
        require(
            "exceptionDetails" not in result and "value" in result.get("result", {}),
            "fixture evaluation unavailable",
        )
        return result["result"]["value"]

    def navigate(self, url: str, page: str) -> None:
        self.connected_client().call("Page.navigate", {"url": url})
        until(lambda: self.evaluate("document.body?.dataset.page") == page)

    def observe_frame(self) -> dict[str, Any]:
        frame = self.connected_client().call("Page.getFrameTree")["frameTree"]["frame"]
        return cast(dict[str, Any], frame)

    def fill(self, username: str, password: str) -> None:
        # Only the trusted test helper handles these values; no trace/log output.
        self.evaluate(
            "document.querySelector('[name=username]').value=" + json.dumps(username)
        )
        self.evaluate(
            "document.querySelector('[name=password]').value=" + json.dumps(password)
        )

    def submit(self, expected_page: str) -> None:
        self.evaluate("document.querySelector('form').submit(); true")
        until(lambda: self.evaluate("document.body?.dataset.page") == expected_page)

    def submit_login(self, origin: str, expected_page: str) -> tuple[str, str, str]:
        # Capture and submit the exact same form in one browser evaluation.
        result = self.evaluate(
            """(() => {
                const form = document.querySelector('form');
                const login = """
            + json.dumps(origin + "/login")
            + """;
                if (self !== top || location.href !== login || form?.action !== login
                    || form.method !== 'post' || form.target !== '') return null;
                const data = new FormData(form);
                const credentials = ['username', 'password', 'attempt'].map(
                    field => data.get(field)
                );
                if (credentials.some(value => typeof value !== 'string')) return null;
                form.submit();
                return credentials;
            })()"""
        )
        require(
            type(result) is list
            and len(result) == 3
            and all(type(value) is str for value in result)
        )
        until(lambda: self.evaluate("document.body?.dataset.page") == expected_page)
        return result[0], result[1], result[2]

    def request(self, route: str, body: dict[str, str] | None = None) -> Any:
        require(route.startswith("/") and not route.startswith("//"))
        options: dict[str, str | dict[str, str]] = {
            "credentials": "same-origin",
            "cache": "no-store",
            "redirect": "error",
        }
        if body is not None:
            options.update(
                {
                    "method": "POST",
                    "body": urllib.parse.urlencode(body),
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                }
            )
        return self.evaluate(
            "(async()=>{const r=await fetch("
            + json.dumps(route)
            + ","
            + json.dumps(options)
            + ");return [r.status,await r.text()]})()"
        )


def identity(browser: AccountBrowser) -> tuple[str, str]:
    reply = browser.request("/whoami")
    require(
        type(reply) is list
        and len(reply) == 2
        and type(reply[0]) is int
        and reply[0] == 200
        and type(reply[1]) is str
        and len(reply[1]) <= 512
    )
    observed = json.loads(reply[1], object_pairs_hook=pairs)
    require(
        type(observed) is dict
        and set(observed) == {"user", "attempt"}
        and type(observed["user"]) is str
        and type(observed["attempt"]) is str
    )
    return observed["user"], observed["attempt"]


class LoginCapture:
    """One submitted login, held privately for its original fixture grant."""

    def __init__(self, browser: AccountBrowser, grant: Grant, opted_in: bool) -> None:
        self.browser = browser
        self.grant = grant
        self.enabled = opted_in
        self.submitted = False
        self._pending: tuple[str, str, str] | None = None

    def check_frame(self) -> None:
        frame = self.browser.observe_frame()
        target = self.grant.target
        require(
            frame.get("id") == target.frame
            and frame.get("securityOrigin") == target.frame_origin
            and type(frame.get("url")) is str
            and frame["url"].startswith(target.frame_origin + "/")
        )

    def submit(self, expected_page: str) -> str | None:
        require(not self.submitted)
        self.submitted = True
        if not self.enabled:
            self.browser.submit(expected_page)
            return None
        self.check_frame()
        self._pending = self.browser.submit_login(
            self.grant.target.frame_origin, expected_page
        )
        return self._pending[2]

    def discard(self) -> None:
        self._pending = None

    def take(self, grant: Grant) -> Login:
        captured = self._pending
        self.discard()
        if captured is None or grant != self.grant:
            raise RuntimeError("fixture login capture unavailable")
        user, password, attempt = captured
        self.check_frame()
        observed = identity(self.browser)
        self.check_frame()
        require(
            user == grant.target.binding.account
            and re.fullmatch(r"[0-9a-f]{48}", attempt) is not None
            and observed == (user, attempt)
        )
        return Login(user, password, authenticated=True)
