"""Local boundary for the shared decoder's protected public validation record."""
import hashlib
import json
import os
from pathlib import Path
import stat


# Original inputs/records are small; saved plans/previews allow 32 MiB.
INPUT_LIMIT = 65536
RECORD_LIMIT = 1024 * 1024
ARTIFACT_LIMIT = 32 * 1024 * 1024


def read_regular(path, artifact=False):
    return read_bounded(path, ARTIFACT_LIMIT if artifact else INPUT_LIMIT)


def read_bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("regular_file_required")
        raw = file.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file_too_large")
    return raw


def effective(raw, record):
    path = Path(record).absolute()
    for parent in (path, *path.parents):
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or (info.st_mode & 0o022 and not (stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX)) or info.st_uid not in (0, os.geteuid()):
            raise ValueError("unsafe_validation_record")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
        raise ValueError("unsafe_validation_record")
    value = json.loads(read_bounded(path, RECORD_LIMIT))
    if set(value) != {"inputs_sha256", "effective_inputs"} or value["inputs_sha256"] != hashlib.sha256(raw).hexdigest() or not isinstance(value["effective_inputs"], dict):
        raise ValueError("validation_input_mismatch")
    return value["effective_inputs"]
