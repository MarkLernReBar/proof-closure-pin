"""Repository-stable cross-platform file hashing helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Sequence

DEFAULT_RAW_ARTIFACT_MARKERS: tuple[str, ...] = ()


def repository_bytes(
    path: Path,
    *,
    raw_artifact_markers: Sequence[str] = DEFAULT_RAW_ARTIFACT_MARKERS,
) -> bytes:
    """Return bytes normalized across checkout line-ending modes (CRLF -> LF for UTF-8 text)."""
    raw = path.read_bytes()
    normalized_path = path.as_posix()
    if any(marker in normalized_path for marker in raw_artifact_markers):
        return raw
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    return raw.replace(b"\r\n", b"\n")


def sha256_file(
    path: Path,
    *,
    raw_artifact_markers: Sequence[str] = DEFAULT_RAW_ARTIFACT_MARKERS,
) -> str:
    return hashlib.sha256(repository_bytes(path, raw_artifact_markers=raw_artifact_markers)).hexdigest()
