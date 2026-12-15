"""Bounded PinchTab HTTP transport for an already authorized native session.

This is a transport, not an authority issuer. A trusted caller must hold the
exclusive Browser input guard for the entire call and fence the server token
before transferring control. No route here starts an instance or profile.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import time
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, cast
from urllib.parse import urlsplit

from browser_runtime.credentials import Target


class NativeDenied(Exception):
    """Sanitized native transport or binding failure."""


class _TransientNavigation(NativeDenied):
    """Fresh tab and snapshot URLs disagree during a bounded readback."""


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_MAX_BODY = 1 << 20


def _id(value: str) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise NativeDenied("native binding denied")
    return value


def _origin(value: str) -> str:
    if type(value) is not str or any(
        c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value
    ):
        raise NativeDenied("native binding denied")
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError:
        raise NativeDenied("native binding denied") from None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise NativeDenied("native binding denied")
    return parsed.scheme + "://" + parsed.netloc


@dataclass(frozen=True)
class TabObservation:
    instance_id: str
    tab_id: str
    url: str
    snapshot_sha256: str
    vocabulary_token: str
    refs: frozenset[str]
    tab_ids: frozenset[str]


@dataclass(frozen=True)
class PinchTabServerBinding:
    """One pinned PinchTab server process and its local HTTP listener."""

    pid: int
    host: str
    port: int
    executable_sha256: str
    starttime: str
    listener_inode: str

    @classmethod
    def attest(
        cls, *, pid: int, host: str, port: int, executable_sha256: str
    ) -> PinchTabServerBinding:
        binding = cls(pid, host, port, executable_sha256, "", "")
        starttime, inode = binding._inspect()
        return cls(pid, host, port, executable_sha256, starttime, inode)

    def _inspect(self) -> tuple[str, str]:
        try:
            if (
                type(self.pid) is not int
                or self.pid < 1
                or self.host not in ("127.0.0.1", "::1")
                or type(self.port) is not int
                or not 1 <= self.port <= 65535
                or len(self.executable_sha256) != 64
                or any(c not in "0123456789abcdef" for c in self.executable_sha256)
            ):
                raise ValueError
            base = Path(f"/proc/{self.pid}")
            if os.stat(base / "ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                raise ValueError
            starttime = (base / "stat").read_text().rsplit(") ", 1)[1].split()[19]
            args = [
                part.decode("utf-8")
                for part in (base / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            ]
            if (
                len(args) < 2
                or args[1] != "server"
                or "--bind" not in args
                or args[args.index("--bind") + 1] != self.host
                or "--port" not in args
                or args[args.index("--port") + 1] != str(self.port)
            ):
                raise ValueError
            with (base / "exe").open("rb") as executable:
                if (
                    hashlib.file_digest(executable, "sha256").hexdigest()
                    != self.executable_sha256
                ):
                    raise ValueError
            local = (
                "0100007F"
                if self.host == "127.0.0.1"
                else "00000000000000000000000001000000"
            )
            table = (
                "/proc/self/net/tcp"
                if self.host == "127.0.0.1"
                else "/proc/self/net/tcp6"
            )
            listeners = set()
            for line in Path(table).read_text().splitlines()[1:]:
                parts = line.split()
                if parts[1] == f"{local}:{self.port:04X}" and parts[3] == "0A":
                    listeners.add(parts[9])
            owned = set()
            for fd in (base / "fd").iterdir():
                target = os.readlink(fd)
                if target.startswith("socket:[") and target.endswith("]"):
                    owned.add(target[8:-1])
            found = listeners & owned
            if len(found) != 1:
                raise ValueError
            return starttime, found.pop()
        except (OSError, ValueError, IndexError, UnicodeError, TypeError):
            raise NativeDenied("native server binding denied") from None

    def verify(self) -> None:
        if self._inspect() != (self.starttime, self.listener_inode):
            raise NativeDenied("native server binding denied")


class PinchTabNative:
    """Talk only to one preselected instance, tab and trusted Target origin."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        token: str,
        instance_id: str,
        profile_id: str,
        tab_id: str,
        expected_origin: str,
        server_binding: PinchTabServerBinding,
        timeout: float = 2.0,
    ) -> None:
        if (
            host not in ("127.0.0.1", "::1")
            or type(port) is not int
            or not 1 <= port <= 65535
        ):
            raise NativeDenied("native endpoint denied")
        if type(token) is not str or not token or "\r" in token or "\n" in token:
            raise NativeDenied("native token denied")
        if type(timeout) not in (int, float) or not 0 < timeout <= 10:
            raise NativeDenied("native timeout denied")
        if type(server_binding) is not PinchTabServerBinding or (
            server_binding.host,
            server_binding.port,
        ) != (host, port):
            raise NativeDenied("native server policy denied")
        self._host, self._port, self._token = host, port, token
        self._server_binding = server_binding
        self.instance_id, self.profile_id, self.tab_id = map(
            _id, (instance_id, profile_id, tab_id)
        )
        self.expected_origin = _origin(expected_origin)
        if self.expected_origin != expected_origin:
            raise NativeDenied("native binding denied")
        self._timeout = float(timeout)

    def _verify_input_target(self, target: object) -> None:
        """Bind the authenticated input scope to this process and physical tab."""
        if type(target) is not Target:
            raise NativeDenied("native action denied")
        try:
            target.validate()
            matched = (
                target.native_session
                == f"pinchtab-{self._server_binding.pid}-{self._server_binding.starttime}"
                and target.binding.browser == self.instance_id
                and target.binding.tab == self.tab_id
                and target.frame == self.tab_id
                and target.binding.origin == self.expected_origin
                and target.frame_origin == self.expected_origin
            )
        except (TypeError, ValueError):
            matched = False
        if not matched:
            raise NativeDenied("native action denied")

    def _request(
        self,
        method: str,
        route: str,
        body: dict[str, object] | None = None,
        *,
        expected_tab: str | None = None,
        require_tab_header: bool = False,
    ) -> bytes:
        self._server_binding.verify()
        connection = http.client.HTTPConnection(
            self._host, self._port, timeout=self._timeout
        )
        payload = (
            None if body is None else json.dumps(body, separators=(",", ":")).encode()
        )
        try:
            # Bind the socket before the final process/listener check. If the
            # listener was replaced between the first check and connect, deny
            # before sending an action. A connected socket cannot silently
            # retarget a replacement server after this check.
            connection.connect()
            self._server_binding.verify()
            connection.request(
                method,
                route,
                body=payload,
                headers={
                    "Authorization": "Bearer " + self._token,
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            raw = response.read(_MAX_BODY + 1)
            if len(raw) > _MAX_BODY:
                raise NativeDenied("native response denied")
            if (
                method == "GET"
                and route == f"/tabs/{self.tab_id}/snapshot"
                and response.status == 500
            ):
                # During an action-triggered navigation, PinchTab can report
                # a transient CDP context loss for this read-only snapshot.
                # action() retries only its post-action readback, never POST.
                raise _TransientNavigation("native snapshot denied")
            if response.status != 200:
                raise NativeDenied("native response denied")
            resolved_tab = response.getheader("X-PinchTab-Tab-Id")
            if expected_tab is not None and (
                (require_tab_header and resolved_tab is None)
                or (resolved_tab is not None and resolved_tab != expected_tab)
            ):
                raise NativeDenied("native binding denied")
            self._server_binding.verify()
            return raw
        except (OSError, http.client.HTTPException, TimeoutError):
            raise NativeDenied("native transport denied") from None
        finally:
            connection.close()

    def _json(
        self,
        method: str,
        route: str,
        body: dict[str, object] | None = None,
        *,
        expected_tab: str | None = None,
    ) -> object:
        try:
            result = json.loads(
                self._request(method, route, body, expected_tab=expected_tab)
            )
            if type(result) in (dict, list):
                return result
        except (UnicodeError, ValueError):
            pass
        raise NativeDenied("native response denied")

    def observe(self) -> TabObservation:
        """Check exact instance/profile/tab binding before a native snapshot."""
        instance = self._json("GET", f"/instances/{self.instance_id}")
        if type(instance) is not dict:
            raise NativeDenied("native response denied")
        if (instance.get("id"), instance.get("profileId"), instance.get("status")) != (
            self.instance_id,
            self.profile_id,
            "running",
        ):
            raise NativeDenied("native binding denied")
        # The orchestrator caches this route unless fresh=1 is requested.
        # Action admission and post-action readback need current tab binding.
        tabs = self._json("GET", f"/instances/{self.instance_id}/tabs?fresh=1")
        if type(tabs) is not list:
            raise NativeDenied("native binding denied")
        tab_ids = [tab.get("id", tab.get("tabId")) for tab in tabs if type(tab) is dict]
        if (
            len(tab_ids) != len(tabs)
            or any(
                type(tab_id) is not str or not _ID.fullmatch(tab_id)
                for tab_id in tab_ids
            )
            or len(tab_ids) != len(set(tab_ids))
        ):
            raise NativeDenied("native binding denied")
        matches = [
            tab
            for tab in tabs
            if type(tab) is dict and tab.get("id", tab.get("tabId")) == self.tab_id
        ]
        if (
            len(matches) != 1
            or matches[0].get("instanceId") != self.instance_id
            or type(matches[0].get("url")) is not str
        ):
            raise NativeDenied("native binding denied")
        url = matches[0]["url"]
        if _origin(url) != self.expected_origin:
            raise NativeDenied("native binding denied")
        snapshot = self._request(
            "GET",
            f"/tabs/{self.tab_id}/snapshot",
            expected_tab=self.tab_id,
            require_tab_header=True,
        )
        try:
            document = json.loads(snapshot)
        except (UnicodeError, ValueError):
            raise NativeDenied("native snapshot denied") from None
        if type(document) is not dict:
            raise NativeDenied("native snapshot denied")
        if document.get("url") != url:
            raise _TransientNavigation("native snapshot denied")
        nodes = document.get("nodes")
        token = document.get("vocabularyToken")
        if (
            type(nodes) is not list
            or type(document.get("count")) is not int
            or document["count"] != len(nodes)
            or document.get("truncated") is True
            or type(token) is not str
            or re.fullmatch(r"ep_[A-Z2-7]{20}", token) is None
            or any(type(node) is not dict for node in nodes)
        ):
            raise NativeDenied("native snapshot denied")
        refs = [node.get("ref") for node in nodes if node.get("ref") is not None]
        if len(refs) != len(set(refs)) or any(
            type(ref) is not str or not re.fullmatch(r"e[0-9]{1,8}", ref)
            for ref in refs
        ):
            raise NativeDenied("native snapshot denied")
        return TabObservation(
            self.instance_id,
            self.tab_id,
            url,
            hashlib.sha256(snapshot).hexdigest(),
            token,
            frozenset(refs),
            frozenset(cast(list[str], tab_ids)),
        )

    def action(
        self,
        *,
        kind: str,
        ref: str,
        input_scope: Callable[[], AbstractContextManager[Target]],
    ) -> TabObservation:
        """Issue one bounded action; ambiguous transport outcomes are never retried."""
        if kind != "click" or not re.fullmatch(r"e[0-9]{1,8}", ref):
            raise NativeDenied("native action denied")
        # The trusted composition root supplies a durable lease guard whose
        # lifetime covers read-before, the HTTP effect, and read-after. Its
        # close must block transfer until any in-flight action has drained.
        with input_scope() as admitted:
            self._verify_input_target(admitted)
            before = self.observe()
            if ref not in before.refs:
                raise NativeDenied("native action denied")
            result = self._json(
                "POST",
                f"/tabs/{self.tab_id}/action",
                {
                    "kind": kind,
                    "ref": ref,
                    "vocab": before.vocabulary_token,
                    "vocabTab": self.tab_id,
                    "autoSwitch": False,
                },
                expected_tab=self.tab_id,
            )
            if (
                type(result) is not dict
                or result.get("success") is not True
                or (
                    type(result.get("result")) is dict
                    and "switchedToTab" in result["result"]
                )
            ):
                raise NativeDenied("native response denied")
            # A click can complete while PinchTab's fresh tab inventory and
            # snapshot still straddle a navigation. Retry only this read-only
            # mismatch, never the dispatched action, while the input fence is
            # held. Every other binding or transport failure remains terminal.
            settle_deadline = time.monotonic() + self._timeout
            while True:
                try:
                    after = self.observe()
                    break
                except _TransientNavigation:
                    remaining = settle_deadline - time.monotonic()
                    if remaining <= 0:
                        raise NativeDenied("native snapshot denied") from None
                    time.sleep(min(0.05, remaining))
            if after.tab_ids != before.tab_ids:
                raise NativeDenied("native binding denied")
            return after
