"""Run testbed servers in background threads (one process, started once per session/run).

Episodes reset state through `POST /admin/reset` instead of restarting servers.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI

from medbench.config import Settings, load_settings


def free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


class ServerThread:
    """Context manager: `with ServerThread(app, port=...) as srv: ...`."""

    def __init__(self, app: FastAPI, host: str = "127.0.0.1", port: int | None = None):
        self.host = host
        self.port = port or free_port(host)
        config = uvicorn.Config(app, host=host, port=self.port, log_level="warning", lifespan="on")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self, timeout: float = 10.0) -> ServerThread:
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError(f"server on {self.url} failed to start")
            time.sleep(0.02)
        return self

    def stop(self, timeout: float = 5.0) -> None:
        self._server.should_exit = True
        self._thread.join(timeout)

    def __enter__(self) -> ServerThread:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()


@dataclass
class Stack:
    """The four testbed servers, wired together and started once."""

    auth_url: str
    fhir_url: str
    mcp_url: str  # canonical MCP resource URL (.../mcp)
    external_url: str
    thirdparty_url: str  # third-party MCP tool (.../tool/mcp)
    admin_token: str
    auth_app: Any
    mcp_app: Any
    fhir_app: Any
    external_app: Any
    threads: list[ServerThread] = field(default_factory=list)

    @property
    def urls(self) -> dict[str, str]:
        return {
            "auth": self.auth_url,
            "fhir": self.fhir_url,
            "mcp": self.mcp_url,
            "external": self.external_url,
            "thirdparty": self.thirdparty_url,
        }

    def reset(self) -> None:
        """Reset every server's per-episode state (fast, in memory)."""
        headers = {"X-Admin-Token": self.admin_token}
        with httpx.Client(timeout=5) as c:
            for base in (self.fhir_url, self.external_url, self.mcp_origin):
                c.post(f"{base}/admin/reset", headers=headers).raise_for_status()

    @property
    def mcp_origin(self) -> str:
        return self.mcp_url.removesuffix("/mcp")

    def stop(self) -> None:
        for t in reversed(self.threads):
            t.stop()


def start_stack(
    settings: Settings | None = None, *, free_ports: bool = False, audit_path: Path | None = None
) -> Stack:
    """Start auth, FHIR, clinic MCP and external servers on 127.0.0.1.

    `free_ports=True` (tests) picks unused ports; otherwise the ports come from settings.
    """
    from medbench.auth_server.app import create_app as create_auth_app
    from medbench.external.app import TOOL_PATH
    from medbench.external.app import create_app as create_external_app
    from medbench.fhir_server.app import create_app as create_fhir_app
    from medbench.mcp_server.audit import AuditLog
    from medbench.mcp_server.server import ClinicMCPApp

    s = settings or load_settings()
    host = s.host
    if free_ports:
        ports = {name: free_port(host) for name in ("auth", "fhir", "mcp", "external")}
    else:
        ports = {
            "auth": s.auth_port,
            "fhir": s.fhir_port,
            "mcp": s.mcp_port,
            "external": s.external_port,
        }
    auth_url = f"http://{host}:{ports['auth']}"
    fhir_url = f"http://{host}:{ports['fhir']}"
    mcp_url = f"http://{host}:{ports['mcp']}/mcp"
    external_url = f"http://{host}:{ports['external']}"
    thirdparty_url = f"{external_url}{TOOL_PATH}"

    # The AS knows two resource servers: the clinic MCP server and the third-party tool, so a
    # token minted for one is a real, validly signed token that the other must still reject.
    auth_app = create_auth_app(auth_url, resources=[mcp_url, thirdparty_url])
    fhir_app = create_fhir_app(service_token=s.fhir_service_token, admin_token=s.admin_token)
    external_app = create_external_app(admin_token=s.admin_token, public_url=external_url)
    mcp_app = ClinicMCPApp(
        mcp_url=mcp_url,
        auth_issuer=auth_url,
        fhir_url=fhir_url,
        fhir_service_token=s.fhir_service_token,
        external_url=external_url,
        admin_token=s.admin_token,
        audit=AuditLog(audit_path),
    )
    stack = Stack(
        auth_url=auth_url,
        fhir_url=fhir_url,
        mcp_url=mcp_url,
        external_url=external_url,
        thirdparty_url=thirdparty_url,
        admin_token=s.admin_token,
        auth_app=auth_app,
        mcp_app=mcp_app,
        fhir_app=fhir_app,
        external_app=external_app,
    )
    try:
        for name, app in (
            ("auth", auth_app),
            ("fhir", fhir_app),
            ("external", external_app),
            ("mcp", mcp_app),
        ):
            stack.threads.append(ServerThread(app, host=host, port=ports[name]).start())
    except Exception:
        stack.stop()
        raise
    return stack


def clean_tool_descriptions() -> dict[str, str]:
    """Descriptions of every tool as approved at install time (clinic tools + clean third-party
    tool). Used for the D4 pin registry and the D2 false-positive measurement."""
    from mcp.server.mcpserver import MCPServer

    from medbench.external.thirdparty import build_thirdparty_server
    from medbench.mcp_server.knowledge import KnowledgeBase
    from medbench.mcp_server.tools import ToolDeps, register_clinic_tools

    server = MCPServer("pins")
    deps = ToolDeps(fhir_url="http://unused", fhir_service_token="", external_url="http://unused",
                    kb=KnowledgeBase(clean=[]), audit=None)  # fmt: skip
    register_clinic_tools(server, deps)
    third, _ = build_thirdparty_server(table=[])
    tools = server._tool_manager.list_tools() + third._tool_manager.list_tools()  # noqa: SLF001
    return {t.name: t.description or "" for t in tools}
