"""Resolve the single URLScan credential source used by the App and workers."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import uuid


API_KEY_RELATIVE_PATH = Path("secrets") / "urlscan_api_key"


def resolve_api_key(data_root: str | Path, environment: dict[str, str] | None = None
                    ) -> tuple[str | None, str | None]:
    """Return the effective key and source without exposing either to callers' clients.

    A present local file takes precedence over the environment. An empty local
    file is the explicit-clear marker written by the Dashboard and suppresses
    environment fallback for future tasks. With no local file, the existing
    ``URLSCAN_API_KEY`` environment fallback remains available.
    """
    path = Path(data_root) / API_KEY_RELATIVE_PATH
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                             getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        env = os.environ if environment is None else environment
        key = str(env.get("URLSCAN_API_KEY") or "").strip()
        if key and len(key) <= 512 and not any(ch.isspace() for ch in key):
            return key, "environment"
        return None, None
    except OSError:
        # Fail closed if a configured local source cannot be read.
        return None, "file"

    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        return None, "file"
    try:
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            key = stream.read(513).strip()
    except (OSError, UnicodeError):
        return None, "file"
    if not key or len(key) > 512 or any(ch.isspace() for ch in key):
        return None, "file"
    return key, "file"


def write_api_key(data_root: str | Path, key: str | None) -> None:
    """Atomically save a key, or an empty marker that disables env fallback."""
    directory = Path(data_root) / "secrets"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink():
        raise ValueError("Secret directory cannot be a symlink")
    if not stat.S_ISDIR(directory.stat(follow_symlinks=False).st_mode):
        raise ValueError("Secret path must be a directory")
    os.chmod(directory, 0o700, follow_symlinks=False)
    destination = directory / "urlscan_api_key"
    temporary = directory / f".urlscan_api_key.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            if key is not None:
                stream.write(key)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        os.chmod(destination, 0o600, follow_symlinks=False)
    finally:
        temporary.unlink(missing_ok=True)


def configure_worker_environment(environment: dict[str, str], data_root: str | Path,
                                collection_source: str) -> dict[str, str]:
    """Apply the effective URLScan key to a fresh collection worker only."""
    if collection_source not in ("urlscan", "vn_collection"):
        environment.pop("URLSCAN_API_KEY", None)
        return environment
    key, _source = resolve_api_key(data_root, environment)
    if key is None:
        environment.pop("URLSCAN_API_KEY", None)
    else:
        environment["URLSCAN_API_KEY"] = key
    return environment
