"""Bounded input helpers shared by the command-line tools."""

from pathlib import Path

MAX_INPUT_BYTES = 20 * 1024 * 1024


def read_bytes(path: str | Path, limit: int = MAX_INPUT_BYTES) -> bytes:
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"input exceeds {limit} bytes")
    return data


def read_text(path: str | Path) -> str:
    return read_bytes(path).decode("utf-8-sig")
