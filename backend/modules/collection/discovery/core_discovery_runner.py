"""One-shot provider discovery subprocess with JSON-lines IPC and no database."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import sys
import threading

from backend.modules.collection.discovery.core_discovery import discover


def emit(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False) + "\n")
    sys.stdout.flush()


def _process_start_time(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        close = stat.rfind(")")
        return stat[close + 2:].split()[19]
    except (FileNotFoundError, IndexError, OSError):
        return None


def _watch_parent(payload, stopped):
    parent_pid = payload.get("parent_pid")
    parent_start = payload.get("parent_start_time")
    if (not isinstance(parent_pid, int) or parent_pid <= 1
            or os.getpgrp() != os.getpid()):
        return
    while not stopped.wait(1.0):
        current = _process_start_time(parent_pid)
        if current is None or (parent_start is not None and current != str(parent_start)):
            # This subprocess owns its process group; terminate provider HTTP work
            # promptly if the backend disappears without running its shutdown hook.
            try:
                os.killpg(os.getpgrp(), signal.SIGTERM)
            except ProcessLookupError:
                pass
            return


def main():
    watcher_stop = threading.Event()
    watcher = None
    try:
        payload = json.load(sys.stdin)
        watcher = threading.Thread(target=_watch_parent, args=(payload, watcher_stop),
                                   name="viphish-discovery-parent-watch", daemon=True)
        watcher.start()
        candidates, summary = discover(
            payload["discovery"], checkpoint_dir=payload.get("checkpoint_dir")
        )
        emit({"type": "discovery_candidates", "task_id": payload["task_id"],
              "candidates": candidates, "summary": summary})
        return 0
    except KeyboardInterrupt:
        return 130
    except BaseException as exc:
        emit({"type": "worker_error", "error": type(exc).__name__,
              "message": str(exc)[:1000]})
        return 1
    finally:
        watcher_stop.set()
        if watcher is not None:
            watcher.join(timeout=1.5)


if __name__ == "__main__":
    raise SystemExit(main())
