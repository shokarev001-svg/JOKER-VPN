"""Scheduled encrypted local backup, with explicit provisioning and bounded storage."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

from encrypted_backup import create_bundle, private_directory, MAX_BUNDLE
from security_checkpoint import read_private, validate_sequence

NAME = re.compile(r"ledger-([0-9]{19})\.age")
MAX_LOCAL = 14
MIN_FREE = 4 * MAX_BUNDLE


def persist_counter(path, sequence):
    fd, name = tempfile.mkstemp(prefix=".sequence-", dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write((str(sequence)+"\n").encode("ascii"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(name,path)
        directory = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def run_backup(database, directory, recipient_file, key_file, *, create=create_bundle, free=None):
    directory = Path(directory)
    private_directory(directory)
    recipient = read_private(recipient_file,256).decode("ascii").strip()
    key = read_private(key_file,32)
    if len(key) != 32:
        raise ValueError("invalid checkpoint key")
    lock_path = directory/"backup.lock"
    fd = os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
            raise ValueError("unsafe lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        counter = directory/"sequence"
        # Counter must be provisioned explicitly; never guess after loss.
        raw = read_private(counter,32).decode("ascii").strip()
        if not re.fullmatch(r"[0-9]{1,19}",raw):
            raise ValueError("invalid sequence counter")
        last = int(raw)
        if last != 0:
            validate_sequence(last)
        files = []
        for path in directory.iterdir():
            match = NAME.fullmatch(path.name)
            if match:
                meta = path.lstat()
                if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
                    raise ValueError("unsafe backup")
                files.append(int(match.group(1)))
        if any(value > last for value in files):
            raise ValueError("counter rolled back")
        if len(files) >= MAX_LOCAL:
            raise ValueError("local retention limit reached; independent export required")
        available = shutil.disk_usage(directory).free if free is None else free
        if available < MIN_FREE:
            raise ValueError("insufficient free space")
        sequence = last + 1
        validate_sequence(sequence)
        # Reserve before encryption; failed operations leave gaps, never reuse numbers.
        persist_counter(counter,sequence)
        destination = directory/f"ledger-{sequence:019d}.age"
        create(database,destination,recipient,key,sequence)
        return sequence
    finally:
        os.close(fd)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database",type=Path,required=True)
    parser.add_argument("--directory",type=Path,required=True)
    parser.add_argument("--recipient-file",type=Path,required=True)
    parser.add_argument("--key-file",type=Path,required=True)
    args = parser.parse_args()
    try:
        sequence = run_backup(args.database,args.directory,args.recipient_file,args.key_file)
    except Exception:
        print("SCHEDULED_BACKUP_FAILED")
        return 1
    print(f"SCHEDULED_BACKUP_CREATED sequence={sequence}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
