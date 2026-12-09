"""Read-only integrity gate for an already encrypted backup artifact.

Expected SHA-256 must come from independently authenticated metadata.
This is not encryption, authentication, backup creation, or live restoration.
Linux only: rejects symlinks, non-regular files and oversized artifacts.
"""
import hashlib
import hmac
import os
import re
import stat

def verify_encrypted_artifact(path, expected_sha256, max_bytes=1024**3):
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
        raise ValueError("invalid trusted digest")
    if type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024**3:
        raise ValueError("invalid size limit")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= max_bytes:
            raise ValueError("invalid artifact type or size")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("artifact exceeds size limit")
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ) or total != before.st_size:
            raise ValueError("artifact changed during verification")
        return hmac.compare_digest(digest.hexdigest(), expected_sha256.lower())
