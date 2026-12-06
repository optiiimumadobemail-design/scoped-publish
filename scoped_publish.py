"""scoped-publish: publish a static folder into ONE scoped remote folder over FTP/FTPS.

Design goals
* Never touch anything outside the configured remote root.
* Only upload what changed (SHA-256 manifest stored in the remote root).
* ``--prune`` only deletes files that this tool uploaded earlier (listed in the manifest).
* Secrets (.env, private keys, ...) are never uploaded.
* Credentials come from environment variables only, never from flags or files.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import os
import posixpath
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Protocol

__version__ = "0.1.0"

MANIFEST_NAME = ".scoped-publish-manifest.json"

DEFAULT_IGNORE = [
    ".git",
    "node_modules",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa*",
    "credentials*.json",
    ".DS_Store",
    "*.log",
]


class ScopeError(Exception):
    """Raised when an operation would leave the allowed remote root or is unsafe."""


# --------------------------------------------------------------------------- paths


def validate_remote_root(root: str) -> str:
    """Return a normalised remote root or raise ScopeError.

    The root must be absolute, free of ``..`` and at least two levels deep so a
    typo can never make the tool operate on ``/`` or a whole account folder.
    """
    if not root or not root.startswith("/"):
        raise ScopeError("remote root must be an absolute path such as /public_html/site")
    if ".." in root.split("/"):
        raise ScopeError("remote root must not contain '..'")
    norm = posixpath.normpath(root)
    if len([p for p in norm.split("/") if p]) < 2:
        raise ScopeError("remote root must be at least two levels deep (e.g. /public_html/site)")
    return norm


def safe_join(root: str, rel: str) -> str:
    """Join ``rel`` under ``root`` and guarantee the result stays inside it."""
    if not rel or rel.startswith("/") or "\\" in rel or ".." in rel.split("/"):
        raise ScopeError(f"unsafe path rejected: {rel!r}")
    joined = posixpath.normpath(posixpath.join(root, rel))
    if not joined.startswith(root + "/"):
        raise ScopeError(f"path escapes remote root: {rel!r}")
    return joined


def is_ignored(rel: str, patterns: List[str]) -> bool:
    parts = rel.split("/")
    for pattern in patterns:
        if fnmatch.fnmatch(rel, pattern) or any(fnmatch.fnmatch(p, pattern) for p in parts):
            return True
    return False


# ------------------------------------------------------------------------ scanning


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_files(src: Path, ignore: List[str]) -> Dict[str, str]:
    """Return ``{relative_posix_path: sha256}`` for every publishable file."""
    src = Path(src)
    if not src.is_dir():
        raise ScopeError(f"source is not a directory: {src}")
    result: Dict[str, str] = {}
    for current, dirnames, filenames in os.walk(src, followlinks=False):
        current_path = Path(current)
        for name in list(dirnames):
            full = current_path / name
            rel = full.relative_to(src).as_posix()
            if is_ignored(rel, ignore):
                dirnames.remove(name)
            elif full.is_symlink():
                raise ScopeError(f"symlinked directory refused: {rel}")
        for name in filenames:
            full = current_path / name
            rel = full.relative_to(src).as_posix()
            if is_ignored(rel, ignore):
                continue
            if full.is_symlink():
                raise ScopeError(f"symlink refused: {rel}")
            result[rel] = sha256_file(full)
    return result


# ---------------------------------------------------------------------------- plan


@dataclass
class Plan:
    upload: List[str] = field(default_factory=list)
    delete: List[str] = field(default_factory=list)
    unchanged: int = 0


def make_plan(local: Dict[str, str], remote: Dict[str, str], prune: bool) -> Plan:
    plan = Plan()
    for rel in sorted(local):
        if remote.get(rel) == local[rel]:
            plan.unchanged += 1
        else:
            plan.upload.append(rel)
    if prune:
        plan.delete = sorted(rel for rel in remote if rel not in local)
    return plan


# -------------------------------------------------------------------------- backends


class Backend(Protocol):
    def read(self, path: str) -> Optional[bytes]: ...
    def write(self, path: str, data: bytes) -> None: ...
    def delete(self, path: str) -> None: ...


class MemoryBackend:
    """In-memory backend used by the tests (and handy for experiments)."""

    def __init__(self, files: Optional[Dict[str, bytes]] = None) -> None:
        self.files: Dict[str, bytes] = dict(files or {})

    def read(self, path: str) -> Optional[bytes]:
        return self.files.get(path)

    def write(self, path: str, data: bytes) -> None:
        self.files[path] = data

    def delete(self, path: str) -> None:
        self.files.pop(path, None)


class FtpBackend:
    """FTP / FTPS backend built on the standard library."""

    def __init__(self, host: str, user: str, password: str, port: int = 21, tls: bool = True) -> None:
        import ftplib

        self._ftplib = ftplib
        self.ftp = ftplib.FTP_TLS() if tls else ftplib.FTP()
        self.ftp.connect(host, port, timeout=30)
        self.ftp.login(user, password)
        if tls:
            self.ftp.prot_p()
        self._known_dirs: set = set()

    def _ensure_dir(self, directory: str) -> None:
        current = ""
        for part in [p for p in directory.split("/") if p]:
            current += "/" + part
            if current in self._known_dirs:
                continue
            try:
                self.ftp.mkd(current)
            except self._ftplib.error_perm:
                pass  # already exists
            self._known_dirs.add(current)

    def read(self, path: str) -> Optional[bytes]:
        buffer = io.BytesIO()
        try:
            self.ftp.retrbinary(f"RETR {path}", buffer.write)
        except self._ftplib.error_perm:
            return None
        return buffer.getvalue()

    def write(self, path: str, data: bytes) -> None:
        self._ensure_dir(posixpath.dirname(path))
        self.ftp.storbinary(f"STOR {path}", io.BytesIO(data))

    def delete(self, path: str) -> None:
        try:
            self.ftp.delete(path)
        except self._ftplib.error_perm:
            pass

    def close(self) -> None:
        try:
            self.ftp.quit()
        except Exception:
            self.ftp.close()


# -------------------------------------------------------------------------- publish


def load_remote_manifest(backend: Backend, root: str) -> Dict[str, str]:
    raw = backend.read(posixpath.join(root, MANIFEST_NAME))
    if not raw:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
        files = data["files"]
        manifest = {str(k): str(v) for k, v in files.items()}
    except (ValueError, KeyError, AttributeError) as exc:
        raise ScopeError("remote manifest is corrupt; refusing to continue") from exc
    for rel in manifest:  # the manifest is untrusted input: validate every entry
        safe_join(root, rel)
    return manifest


def publish(
    src: Path,
    backend: Backend,
    remote_root: str,
    ignore: Optional[List[str]] = None,
    dry_run: bool = False,
    prune: bool = False,
) -> Plan:
    root = validate_remote_root(remote_root)
    patterns = list(DEFAULT_IGNORE) + list(ignore or [])
    local = collect_files(Path(src), patterns)
    if not local:
        raise ScopeError("nothing to publish: the source folder has no publishable files")
    remote = load_remote_manifest(backend, root)
    plan = make_plan(local, remote, prune)
    if dry_run:
        return plan

    src = Path(src)
    for rel in plan.upload:
        backend.write(safe_join(root, rel), (src / rel).read_bytes())
    for rel in plan.delete:
        backend.delete(safe_join(root, rel))

    new_manifest = dict(local)
    if not prune:  # keep knowledge of earlier uploads so a later --prune can clean them
        for rel, digest in remote.items():
            new_manifest.setdefault(rel, digest)
    payload = json.dumps({"version": 1, "files": new_manifest}, indent=2, sort_keys=True)
    backend.write(posixpath.join(root, MANIFEST_NAME), payload.encode("utf-8"))
    return plan


# ----------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scoped-publish",
        description="Publish a static folder into one scoped remote folder over FTP/FTPS.",
        epilog="Credentials: set SCOPED_PUBLISH_USER and SCOPED_PUBLISH_PASSWORD (and optionally SCOPED_PUBLISH_HOST).",
    )
    parser.add_argument("source", help="local folder to publish")
    parser.add_argument("--remote-root", required=True, help="absolute remote folder, e.g. /public_html/my-page")
    parser.add_argument("--host", default=os.environ.get("SCOPED_PUBLISH_HOST"), help="FTP host")
    parser.add_argument("--port", type=int, default=21)
    parser.add_argument("--allow-plain-ftp", action="store_true", help="use unencrypted FTP (not recommended)")
    parser.add_argument("--ignore", action="append", default=[], help="extra ignore pattern (repeatable)")
    parser.add_argument("--prune", action="store_true", help="delete remote files this tool uploaded earlier and that no longer exist locally")
    parser.add_argument("--dry-run", action="store_true", help="show what would happen without changing anything")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    user = os.environ.get("SCOPED_PUBLISH_USER")
    password = os.environ.get("SCOPED_PUBLISH_PASSWORD")
    backend: Optional[FtpBackend] = None
    try:
        validate_remote_root(args.remote_root)
        if args.dry_run and not (args.host and user and password):
            # Offline dry run: compare against an empty remote.
            plan = publish(Path(args.source), MemoryBackend(), args.remote_root, args.ignore, True, args.prune)
        else:
            if not (args.host and user and password):
                print("error: set --host (or SCOPED_PUBLISH_HOST), SCOPED_PUBLISH_USER and SCOPED_PUBLISH_PASSWORD", file=sys.stderr)
                return 2
            backend = FtpBackend(args.host, user, password, args.port, tls=not args.allow_plain_ftp)
            plan = publish(Path(args.source), backend, args.remote_root, args.ignore, args.dry_run, args.prune)
    except ScopeError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    finally:
        if backend is not None:
            backend.close()

    verb = "would upload" if args.dry_run else "uploaded"
    print(f"{verb}: {len(plan.upload)}  unchanged: {plan.unchanged}  {'would delete' if args.dry_run else 'deleted'}: {len(plan.delete)}")
    for rel in plan.upload:
        print(f"  + {rel}")
    for rel in plan.delete:
        print(f"  - {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
