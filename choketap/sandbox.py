"""Sandboxed execution for allowed calls.

Two levels, chosen per tool via `ToolPolicy.sandbox`:

  "inprocess"  timeout + capability enforcement. Cheap. Does *not* contain a
               malicious handler -- it contains a runaway one. Honest about it.
  "docker"     for code-execution tools: no network, read-only fs, dropped
               caps, memory + pid limits. Real containment.

Interception is the security boundary; the sandbox is the blast-radius limiter
for the calls we did allow.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any, Callable

_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="choketap-tool")


class SandboxTimeout(Exception):
    pass


class SandboxUnavailable(Exception):
    pass


def docker_available() -> bool:
    return shutil.which("docker") is not None


def run_inprocess(handler: Callable[..., Any], args: dict[str, Any], timeout_s: float) -> Any:
    """Run with a wall-clock timeout. The thread is abandoned, not killed."""
    fut = _POOL.submit(lambda: handler(**args))
    try:
        return fut.result(timeout=timeout_s)
    except FutureTimeout:
        fut.cancel()
        raise SandboxTimeout(f"tool exceeded {timeout_s}s")


def run_python_in_docker(
    code: str,
    timeout_s: float = 15.0,
    image: str = "python:3.11-slim",
    network: bool = False,
    memory: str = "256m",
) -> str:
    """Execute untrusted Python in a locked-down container. Returns stdout+stderr."""
    if not docker_available():
        raise SandboxUnavailable("docker is not on PATH")

    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "main.py"
        script.write_text(code, encoding="utf-8")
        cmd = [
            "docker", "run", "--rm",
            "--network", "none" if not network else "bridge",
            "--memory", memory,
            "--pids-limit", "64",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
            "-v", f"{script}:/app/main.py:ro",
            "-w", "/app",
            image, "python", "/app/main.py",
        ]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout_s + 5
            )
        except subprocess.TimeoutExpired:
            raise SandboxTimeout(f"container exceeded {timeout_s}s")
        return (proc.stdout + proc.stderr).strip()


def execute(policy, args: dict[str, Any]) -> Any:
    """Dispatch an allowed call through the sandbox its policy asks for."""
    if policy.handler is None:
        raise ValueError(f"tool {policy.name!r} has no handler registered")
    if policy.sandbox == "docker":
        code = args.get("code") or args.get("script")
        if code is None:
            raise ValueError(f"tool {policy.name!r} is docker-sandboxed but took no code argument")
        return run_python_in_docker(str(code), timeout_s=policy.timeout_s)
    return run_inprocess(policy.handler, args, policy.timeout_s)
