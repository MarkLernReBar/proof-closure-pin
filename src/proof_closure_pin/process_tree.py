"""Cross-platform subprocess-group creation and bounded process-tree teardown."""

from __future__ import annotations

import os
import signal
import subprocess
from typing import Any

WINDOWS = os.name == "nt"
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
CTRL_BREAK_EVENT = getattr(signal, "CTRL_BREAK_EVENT", 1)


def isolated_process_group_kwargs() -> dict[str, Any]:
    """Return Popen kwargs that give the child an independently stoppable process tree."""
    if WINDOWS:
        return {"creationflags": CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _wait(process: subprocess.Popen[Any], timeout: float) -> bool:
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


def _stop_posix_tree(process: subprocess.Popen[Any], grace_seconds: float) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        _wait(process, grace_seconds)
        return
    _wait(process, grace_seconds)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=grace_seconds)


def _stop_windows_tree(process: subprocess.Popen[Any], grace_seconds: float) -> None:
    try:
        process.send_signal(CTRL_BREAK_EVENT)
    except (OSError, ValueError):
        pass
    else:
        if _wait(process, grace_seconds):
            return
    try:
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=grace_seconds,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass
    if _wait(process, grace_seconds):
        return
    try:
        process.kill()
    except OSError:
        pass
    process.wait(timeout=grace_seconds)


def stop_process_tree(process: subprocess.Popen[Any], *, grace_seconds: float = 5.0) -> None:
    """Stop and reap a process plus descendants created with isolated process-group kwargs."""
    if WINDOWS and process.poll() is not None:
        return
    if WINDOWS:
        _stop_windows_tree(process, grace_seconds)
    else:
        _stop_posix_tree(process, grace_seconds)
