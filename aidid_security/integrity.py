"""SHA-256 baselines for a small, quiescent local lab directory."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat


def snapshot(directory: str | Path) -> dict:
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("root must be a real directory, not a symlink")
    root = root.resolve()
    files = {}
    skipped = []

    def on_error(error):
        raise error

    for base, dirs, names in os.walk(root, followlinks=False, onerror=on_error):
        for name in sorted(dirs[:]):
            path = Path(base) / name
            if path.is_symlink():
                skipped.append({"path": path.relative_to(root).as_posix(), "reason": "symlink"})
                dirs.remove(name)
        dirs.sort()
        for name in sorted(names):
            path = Path(base) / name
            relative = path.relative_to(root).as_posix()
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode):
                skipped.append({"path": relative, "reason": "symlink_or_special_file"})
                continue
            # O_NOFOLLOW protects the leaf on systems offering it. This is not a
            # race-proof filesystem walker; see docs/LIMITATIONS.md.
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    raise ValueError(f"file changed while opening: {relative}")
                digest = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
            if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError(f"file changed while hashing: {relative}")
            files[relative] = digest.hexdigest()
    return {"schema": "aidid-integrity-v1", "algorithm": "sha256", "files": files,
            "skipped": sorted(skipped, key=lambda row: row["path"])}


def validate(manifest: dict) -> None:
    if not isinstance(manifest, dict) or manifest.get("schema") != "aidid-integrity-v1" or manifest.get("algorithm") != "sha256":
        raise ValueError("unsupported integrity manifest schema or algorithm")
    if not isinstance(manifest.get("files"), dict) or not isinstance(manifest.get("skipped"), list):
        raise ValueError("manifest needs files object and skipped list")
    for path, digest in manifest["files"].items():
        if not isinstance(path, str) or not path or "\\" in path:
            raise ValueError("invalid manifest path")
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or ".." in parsed.parts or parsed.as_posix() != path or path == ".":
            raise ValueError("manifest paths must be normalized relative paths")
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid SHA-256 digest")


def compare(directory: str | Path, baseline: dict) -> dict:
    validate(baseline)
    current = snapshot(directory)
    before, after = baseline["files"], current["files"]
    added = sorted(after.keys() - before.keys())
    removed = sorted(before.keys() - after.keys())
    changed = sorted(k for k in before.keys() & after.keys() if before[k] != after[k])
    return {"tool": "integrity-compare", "added": added, "removed": removed, "changed": changed,
            "unchanged": len(before.keys() & after.keys()) - len(changed),
            "skipped": current["skipped"], "baseline_skipped": baseline["skipped"],
            "interpretation": "A change is not proof of malware; protect and review the baseline separately."}
