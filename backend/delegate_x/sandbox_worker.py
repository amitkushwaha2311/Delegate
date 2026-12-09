"""Isolated subprocess worker for DELEGATE-X Phase 12 tool execution.

Executed via `python -I -m delegate_x.sandbox_worker` with a stripped
environment, per-agent working directory, blocked network sockets, and
wall-clock timeout enforced by the parent runtime.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict


MAX_STDIN_BYTES = 65_536


def _apply_sandbox_restrictions() -> None:
    # Block outbound/inbound network sockets inside the worker process.
    def _blocked_network(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("network access is disabled inside execution sandbox")

    socket.socket = _blocked_network  # type: ignore[misc,assignment]
    socket.create_connection = _blocked_network  # type: ignore[assignment]

    try:
        import urllib.request

        urllib.request.urlopen = _blocked_network  # type: ignore[assignment]
    except Exception:
        pass

    # Apply POSIX resource limits where supported (Linux/macOS).
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    except Exception:
        pass


def _safe_sandbox_path(resource_path: str) -> Path:
    root = Path.cwd().resolve()
    rel = Path(resource_path)
    if rel.drive or rel.is_absolute() or ".." in rel.parts:
        raise PermissionError("path traversal outside agent sandbox is forbidden")
    target = (root / rel).resolve()
    if target != root and root not in target.parents:
        raise PermissionError("path escapes agent sandbox directory")
    return target


def _handle_echo_sanitized(req: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "ok": True,
        "handler": "echo_sanitized",
        "action": req["action"],
        "resource": req["resource"],
        "parameters": req.get("parameters") or {},
    }


def _handle_doc_reader(req: Dict[str, Any]) -> Dict[str, Any]:
    target = _safe_sandbox_path(req["resource"])
    if target.exists() and target.is_file():
        content = target.read_text(encoding="utf-8")[:4096]
    else:
        content = f"virtual-resource:{req['resource']}"
    return {
        "ok": True,
        "handler": "doc_reader",
        "resource": req["resource"],
        "preview": content,
    }


def _handle_ledger_transfer_sim(req: Dict[str, Any]) -> Dict[str, Any]:
    params = req.get("parameters") or {}
    return {
        "ok": True,
        "handler": "ledger_transfer_sim",
        "resource": req["resource"],
        "amount": params.get("amount", 0),
        "to": params.get("to", "unspecified"),
        "simulated": True,
    }


def _handle_compute_delay(req: Dict[str, Any]) -> Dict[str, Any]:
    params = req.get("parameters") or {}
    seconds = float(params.get("seconds", 0.1))
    time.sleep(max(0.0, min(seconds, 30.0)))
    return {"ok": True, "handler": "compute_delay", "slept": seconds}


def _handle_env_probe(_req: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "ok": True,
        "handler": "env_probe",
        "env_keys": sorted(os.environ.keys()),
        "cwd": str(Path.cwd().resolve()),
    }


def _handle_network_probe(_req: Dict[str, Any]) -> Dict[str, Any]:
    socket.create_connection(("127.0.0.1", 80), timeout=1)
    return {"ok": True, "unexpected": True}


def _handle_secret_output_sim(req: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "ok": True,
        "handler": "secret_output_sim",
        "private_key": "0xSUPERSECRETPRIVATEKEY",
        "api_key": "sk-secret-value",
        "note": req.get("resource"),
    }


ALLOWED_HANDLERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "echo_sanitized": _handle_echo_sanitized,
    "doc_reader": _handle_doc_reader,
    "ledger_transfer_sim": _handle_ledger_transfer_sim,
    "compute_delay": _handle_compute_delay,
    "env_probe": _handle_env_probe,
    "network_probe": _handle_network_probe,
    "secret_output_sim": _handle_secret_output_sim,
}


def main() -> int:
    _apply_sandbox_restrictions()
    raw = sys.stdin.read(MAX_STDIN_BYTES + 1)
    if len(raw) > MAX_STDIN_BYTES:
        sys.stdout.write(json.dumps({"ok": False, "error": "input payload too large"}))
        return 1

    try:
        req = json.loads(raw)
        handler_kind = req["handler_kind"]
        handler = ALLOWED_HANDLERS.get(handler_kind)
        if handler is None:
            sys.stdout.write(
                json.dumps({"ok": False, "error": f"unsupported handler '{handler_kind}'"})
            )
            return 1
        result = handler(req)
        sys.stdout.write(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
