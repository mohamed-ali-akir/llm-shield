"""Start and stop a server process together with every process it spawned.

`Popen.terminate()` only stops the process it was given. A uvicorn started with `--workers N`
spawns its workers (`multiprocessing` spawn, about 1 GB each with the ONNX model): on Windows
they outlive their parent, so every test run leaked them. `stop_process_tree` stops the whole
tree: `taskkill /T /F` on Windows, the process group on POSIX (the process must be started with
`TREE_POPEN_KWARGS`, which gives it its own session).
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
from pathlib import Path
from typing import Any

# Give a POSIX child its own process group, so that `os.killpg` reaches its workers too.
TREE_POPEN_KWARGS: dict[str, Any] = {} if os.name == "nt" else {"start_new_session": True}


def stop_process_tree(proc: subprocess.Popen[Any], timeout: float = 30) -> None:
    """Stop `proc` and all its descendants, then wait for `proc` to end."""
    if os.name == "nt":
        # Read the tree first: once the parent is gone, its children can no longer be found
        # through it. /T: the whole tree, /F: console processes ignore a close request.
        tree = descendants(proc.pid)
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        for pid in alive(tree):
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
        proc.wait(timeout=timeout)
        return
    _signal_group(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=timeout)
    # Workers that did not stop with their parent.
    _signal_group(proc.pid, signal.SIGKILL)


def _signal_group(pgid: int, sig: signal.Signals) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, sig)


def descendants(pid: int) -> set[int]:
    """PIDs of every live process below `pid` (children, grandchildren...)."""
    parents = _parent_map()
    found: set[int] = set()
    frontier = {pid}
    while frontier:
        frontier = {child for child, parent in parents.items() if parent in frontier} - found
        found |= frontier
    return found


def alive(pids: set[int]) -> set[int]:
    """The PIDs of `pids` that still run."""
    return pids & set(_parent_map())


def _parent_map() -> dict[int, int]:
    """{pid: parent pid} of every process of the machine."""
    if os.name == "nt":
        out = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId"
                " | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return {int(p["ProcessId"]): int(p["ParentProcessId"]) for p in json.loads(out)}
    parents: dict[int, int] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
        except OSError:
            continue
        # pid (comm) state ppid ...: comm may hold spaces and parentheses.
        parents[int(entry.name)] = int(stat.rsplit(")", 1)[1].split()[1])
    return parents
