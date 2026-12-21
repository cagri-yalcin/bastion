# Module: read-only view of a Linux file system
# Author: cagri-yalcin
#
# Every check reads the host through this class and nothing else, so:
#   - Bastion never writes, executes or changes anything on the audited host
#   - an offline copy or a mounted disk image can be audited with --root
#   - tests run against small fake file systems, on any OS
# Paths are always given as absolute Linux paths ("/etc/ssh/sshd_config") and
# resolved under the root. Symlinks that would leave the root are not followed.

from __future__ import annotations

import glob
import os
import stat
from dataclasses import dataclass
from pathlib import Path

MAX_READ = 1024 * 1024  # config files are small; never load huge files


class Unreadable(Exception):
    """The file exists but cannot be read (usually: needs root)."""


@dataclass
class FileInfo:
    mode: int
    uid: int
    gid: int
    is_dir: bool

    @property
    def perms(self) -> int:
        return stat.S_IMODE(self.mode)

    @property
    def suid(self) -> bool:
        return bool(self.mode & stat.S_ISUID)

    @property
    def world_writable(self) -> bool:
        return bool(self.mode & stat.S_IWOTH)


class SystemView:
    def __init__(self, root: str | os.PathLike = "/", posix_perms: bool | None = None):
        self.root = Path(root).resolve()
        # Windows file systems have no Unix owner/mode bits: every file looks
        # 0666 there. Permission checks must say "can't tell" instead of failing.
        self.posix_perms = (os.name != "nt") if posix_perms is None else posix_perms
        # File owners only mean something on the live system. A copied or
        # extracted tree is usually owned by whoever copied it.
        self.check_owner = self.is_live

    @property
    def is_live(self) -> bool:
        return self.root == Path("/").resolve()

    def _path(self, path: str) -> Path:
        if not path.startswith("/"):
            raise ValueError(f"expected an absolute path, got {path!r}")
        full = (self.root / path.lstrip("/")).resolve()
        if full != self.root and self.root not in full.parents:
            raise Unreadable(f"{path} resolves outside the audited root")
        return full

    def exists(self, path: str) -> bool:
        try:
            return self._path(path).exists()
        except Unreadable:
            return False

    def read(self, path: str) -> str | None:
        """File content, None if it does not exist, Unreadable if it can't be read."""
        try:
            full = self._path(path)
        except Unreadable:
            return None
        if not full.is_file():
            return None
        try:
            with open(full, "rb") as fh:
                return fh.read(MAX_READ).decode("utf-8", errors="replace")
        except PermissionError as exc:
            raise Unreadable(f"{path}: permission denied (run as root for a full audit)") from exc
        except OSError as exc:
            raise Unreadable(f"{path}: {exc.strerror}") from exc

    def glob(self, pattern: str) -> list[str]:
        """Absolute Linux paths matching pattern, sorted (like the shell)."""
        base = str(self.root)
        out = []
        for hit in glob.glob(str(self._path_unchecked(pattern))):
            rel = os.path.relpath(hit, base).replace(os.sep, "/")
            if not rel.startswith(".."):
                out.append("/" + rel)
        return sorted(out)

    def _path_unchecked(self, pattern: str) -> Path:
        return self.root / pattern.lstrip("/")

    def info(self, path: str) -> FileInfo | None:
        try:
            st = os.lstat(self._path(path))
        except (OSError, Unreadable):
            return None
        return FileInfo(st.st_mode, getattr(st, "st_uid", 0), getattr(st, "st_gid", 0), stat.S_ISDIR(st.st_mode))

    def walk(self, path: str, max_files: int = 20000, stats: dict | None = None):
        """Yield (linux_path, FileInfo) under path without following symlinks.

        Stops after max_files files; then stats["truncated"] is set to True, so a caller
        never mistakes a partial scan for a complete one."""
        try:
            start = self._path(path)
        except Unreadable:
            return
        seen = 0
        for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                seen += 1
                if seen > max_files:
                    if stats is not None:
                        stats["truncated"] = True
                    return
                rel = "/" + os.path.relpath(full, self.root).replace(os.sep, "/")
                yield rel, FileInfo(st.st_mode, getattr(st, "st_uid", 0), getattr(st, "st_gid", 0), False)
