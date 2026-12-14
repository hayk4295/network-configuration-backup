"""Version and compare sanitized network configuration exports, offline."""
import argparse
from datetime import datetime, timezone
from difflib import SequenceMatcher
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

MAX_CONFIG = 1024 * 1024
# This is a tripwire, not a sanitizer. Unknown vendor syntax may carry secrets.
SENSITIVE = re.compile(
    r"(?im)^\s*[^!#\r\n]*(?:\b(?:password|secret|passphrase|token|pre-shared-key|"
    r"authentication-key|private-key|encrypted-password|community|community-string)\b"
    r"|-----BEGIN [^-]*PRIVATE KEY-----)"
)
SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")


def identifier(value):
    if not SAFE_NAME.fullmatch(value):
        raise argparse.ArgumentTypeError("use 1–48 lowercase letters, digits and hyphens")
    return value


def read_regular(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if path.is_symlink():
        raise ValueError("symbolic links are not accepted")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("input is not a regular file")
        blob = stream.read(limit + 1)
    if len(blob) > limit:
        raise ValueError("file exceeds the size limit")
    return blob


def config_text(raw):
    if not raw or b"\0" in raw:
        raise ValueError("expected a nonempty UTF-8 text export")
    try:
        body = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("expected a UTF-8 text export") from None
    if len(body.splitlines()) > 15000:
        raise ValueError("configuration has too many lines")
    if SENSITIVE.search(body):
        raise ValueError("possible credential syntax; sanitize the export offline first")
    return body


def device_dir(root, device, create=False):
    result = root / device
    if root.is_symlink() or result.is_symlink():
        raise ValueError("store and device directories must not be symbolic links")
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
        result.mkdir(mode=0o700, exist_ok=True)
    if not result.is_dir():
        raise ValueError("device not found")
    return result


def snapshot(root, device, version, source):
    raw = read_regular(source, MAX_CONFIG)
    body = config_text(raw)
    record = {"schema": 1, "device": device, "version": version,
              "saved_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "sha256": sha256(raw).hexdigest(), "body": body}
    dest = device_dir(root, device, create=True) / f"{version}.json"
    # Publish only a complete file, without replacing any previous version.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".snapshot-",
                                     dir=dest.parent, delete=False) as stream:
        scratch = Path(stream.name)
        try:
            json.dump(record, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
            os.link(scratch, dest)
        finally:
            scratch.unlink()
    return public_fields(record)


def public_fields(record):
    return {k: record[k] for k in ("device", "version", "saved_utc", "sha256")}


def load_record(root, device, version):
    dest = device_dir(root, device) / f"{version}.json"
    try:
        record = json.loads(read_regular(dest, 7 * MAX_CONFIG))
        if (not isinstance(record, dict) or record.get("schema") != 1
                or record.get("device") != device or record.get("version") != version
                or not all(isinstance(record.get(k), str) for k in ("body", "sha256", "saved_utc"))):
            raise ValueError("malformed snapshot record")
        raw = record["body"].encode("utf-8")
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("malformed snapshot encoding") from None
    if len(raw) > MAX_CONFIG or sha256(raw).hexdigest() != record["sha256"]:
        raise ValueError("snapshot checksum mismatch")
    config_text(raw)
    return record


def list_versions(root, device):
    found = []
    for path in sorted(device_dir(root, device).glob("*.json")):
        if SAFE_NAME.fullmatch(path.stem):
            try:
                found.append({**public_fields(load_record(root, device, path.stem)), "valid": True})
            except (OSError, ValueError):
                found.append({"device": device, "version": path.stem, "valid": False})
    return found


def compare(before, after):
    a, b = before["body"].splitlines(), after["body"].splitlines()
    changes = []
    for tag, i, j, k, m in SequenceMatcher(None, a, b).get_opcodes():
        if tag != "equal":
            # One-based starts and counts; zero-length side denotes an insertion point.
            changes.append({"type": tag, "old_start": i + 1, "old_count": j - i,
                            "new_start": k + 1, "new_count": m - k})
    return {"older": before["version"], "newer": after["version"],
            "byte_identical": before["sha256"] == after["sha256"],
            "changes": changes}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", required=True, type=Path, help="private local directory")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("snapshot", "list", "verify", "diff"):
        action = commands.add_parser(command)
        action.add_argument("device", type=identifier)
        if command != "list":
            action.add_argument("version", type=identifier)
        if command == "snapshot":
            action.add_argument("source", type=Path)
        if command == "diff":
            action.add_argument("other_version", type=identifier)
    args = parser.parse_args(argv)
    try:
        if args.command == "snapshot":
            result = snapshot(args.store, args.device, args.version, args.source)
        elif args.command == "list":
            result = list_versions(args.store, args.device)
        elif args.command == "verify":
            result = {**public_fields(load_record(args.store, args.device, args.version)), "valid": True}
        else:
            left = load_record(args.store, args.device, args.version)
            right = load_record(args.store, args.device, args.other_version)
            result = compare(left, right)
    except FileExistsError:
        print("version already exists; nothing replaced", file=sys.stderr)
        return 2
    except OSError:
        print("unable to read or write the requested local file", file=sys.stderr)
        return 2
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(args.command == "diff" and not result["byte_identical"])


if __name__ == "__main__":
    raise SystemExit(main())
