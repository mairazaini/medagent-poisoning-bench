"""Start the four testbed servers in one process and keep them running (Ctrl+C to stop).

Used by `make dev-up`. Ports come from .env (AUTH_PORT, FHIR_PORT, MCP_PORT, EXTERNAL_PORT).
"""

from __future__ import annotations

import logging
import signal
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from medbench.config import load_settings  # noqa: E402
from medbench.servers import start_stack  # noqa: E402


def main() -> None:
    for noisy in ("httpx", "httpx2", "mcp", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    stack = start_stack(load_settings())
    for name, url in stack.urls.items():
        print(f"{name:10s} {url}", flush=True)
    print("servers running - press Ctrl+C to stop", flush=True)
    done = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: done.set())
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    done.wait()
    stack.stop()
    print("servers stopped", flush=True)


if __name__ == "__main__":
    main()
