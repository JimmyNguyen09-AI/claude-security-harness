"""Bounded source selection and reads from the worktree or Git index."""

import errno
import os
import shutil
import stat
import subprocess
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .rules import known_secret

IGNORED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".next",
                          ".tox", ".audit", ".security-harness", "dist", "build"})
MAX_FILE = 2 * 1024 * 1024
MAX_FILES = 10000
MAX_TOTAL = 128 * 1024 * 1024


class AuditError(Exception):
    pass


def trusted_path(root: Path) -> str:
    return os.pathsep.join(
        entry for entry in os.get_exec_path()
        if Path(entry).is_absolute() and not Path(entry).resolve().is_relative_to(root)
    ) or os.defpath


@dataclass(frozen=True)
class Source:
    path: str
    tracked: bool
    oid: str | None = None
    mode: str = ""


class Repository:
    def __init__(self, path: Path):
        path = path.resolve()
        checkout = next((parent for parent in (path, *path.parents) if (parent / ".git").exists()), path)
        self.env = {
            "PATH": trusted_path(checkout),
            "LC_ALL": "C",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        }
        self.git = shutil.which("git", path=self.env["PATH"])
        self.root = path
        root = self.run("rev-parse", "--show-toplevel").removesuffix(b"\n")
        self.root = Path(os.fsdecode(root)).resolve()
        self.env["PATH"] = trusted_path(self.root)
        self.git = shutil.which("git", path=self.env["PATH"])

    def command(self, *args: str) -> list[str]:
        if not self.git:
            raise AuditError("Git executable not available on a trusted PATH.")
        return [self.git, "--literal-pathspecs", "-c", "core.fsmonitor=false",
                "-c", "core.hooksPath=" + os.devnull, *args]

    def run(self, *args: str, maybe_missing: bool = False) -> bytes:
        try:
            result = subprocess.run(self.command(*args), cwd=self.root, env=self.env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise AuditError("Git command failed or timed out.") from None
        if result.returncode == 1 and maybe_missing:
            return b""
        if result.returncode:
            raise AuditError("Git operation failed. Use a Git worktree and a valid, locally available base ref.")
        return result.stdout

    def sources(self, scope: str, base: str | None, paths: list[str]) -> tuple[list[Source], int]:
        index: dict[str, Source] = {}
        conflicts: set[str] = set()
        for entry in records(self.run("ls-files", "--stage", "-z", "--", *paths)):
            meta, name = entry.split("\t", 1)
            mode, oid, stage = meta.split()
            if stage == "0":
                index[name] = Source(name, True, oid, mode)
            else:
                conflicts.add(name)
        if scope == "staged":
            changed = self.diff("--cached", paths=paths)
            return [index[name] for name in sorted(changed & index.keys())], len(changed & conflicts)
        untracked = set(records(self.run("ls-files", "--others", "--exclude-standard", "-z", "--", *paths)))
        if scope == "full":
            selected = index.keys() | untracked | conflicts
        else:
            tip = self.run("rev-parse", "--verify", "--quiet", "HEAD^{commit}", maybe_missing=True).decode().strip()
            if base:
                ref = self.run("rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
                if not tip:
                    raise AuditError("A base ref requires a commit at HEAD.")
                tip = self.run("merge-base", tip, ref).decode().strip()
            selected = self.diff(paths=paths) | self.diff("--cached", paths=paths) | untracked | conflicts
            if tip:
                selected |= self.diff(tip, paths=paths)
        return [index.get(name, Source(name, False)) for name in sorted(selected - conflicts)], len(conflicts & selected)

    def diff(self, *args: str, paths: list[str]) -> set[str]:
        return set(records(self.run("diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                                    "--name-only", "--diff-filter=ACMRTUXB", "-z", *args, "--", *paths)))

    @contextmanager
    def reader(self, scope: str, max_file_bytes: int):
        if scope != "staged":
            root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                yield lambda source: read_worktree(root_fd, source.path, max_file_bytes)
            finally:
                os.close(root_fd)
            return
        with subprocess.Popen(self.command("cat-file", "--batch-command"), cwd=self.root, env=self.env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as git:
            try:
                yield lambda source: read_blob(git, source, max_file_bytes)
            finally:
                # Close stdin before waiting so cat-file sees EOF even after a failed read.
                git.stdin.close()


def records(raw: bytes) -> list[str]:
    return [os.fsdecode(item) for item in raw.split(b"\0") if item]


def path_is_safe(path: str) -> bool:
    parts = path.split("/")
    return all(part and part not in {".", ".."} and part.casefold() != ".git" for part in parts) and all(
        char.isprintable() and char != "\\" for char in path
    )


def excluded_path(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return any(part.casefold() in IGNORED_DIRS for part in parts[:-1])


def path_is_reportable(path: str) -> bool:
    return path_is_safe(path) and not known_secret(path)


def read_worktree(root_fd: int, path: str, max_file_bytes: int = MAX_FILE) -> tuple[bytes | None, str]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with ExitStack() as stack:
            parent = root_fd
            *dirs, name = path.split("/")
            for directory in dirs:
                parent = os.open(directory, flags | os.O_DIRECTORY, dir_fd=parent)
                stack.callback(os.close, parent)
            file_fd = os.open(name, flags, dir_fd=parent)
            with os.fdopen(file_fd, "rb") as file:
                metadata = os.fstat(file.fileno())
                if not stat.S_ISREG(metadata.st_mode):
                    return None, "non_regular"
                if metadata.st_size > max_file_bytes:
                    return None, "size_limit"
                data = file.read(max_file_bytes + 1)
                return (data, "") if len(data) <= max_file_bytes else (None, "size_limit")
    except OSError as error:
        if error.errno == errno.ENOENT:
            return None, "missing"
        if error.errno in {errno.ELOOP, errno.ENOTDIR}:
            return None, "non_regular"
        return None, "read_error"


def read_blob(git: subprocess.Popen, source: Source, max_file_bytes: int) -> tuple[bytes | None, str]:
    def request(action: str) -> list[bytes]:
        git.stdin.write(f"{action} {source.oid}\n".encode("ascii"))
        git.stdin.flush()
        return git.stdout.readline(256).split()

    info = request("info")
    if len(info) != 3 or info[1] != b"blob":
        raise AuditError("Could not read an indexed Git blob.")
    size = int(info[2])
    if size > max_file_bytes:
        return None, "size_limit"
    if request("contents") != info:
        raise AuditError("Git returned inconsistent blob metadata.")
    data = git.stdout.read(size)
    if len(data) != size or git.stdout.read(1) != b"\n":
        raise AuditError("Git returned an incomplete blob.")
    return data, ""
