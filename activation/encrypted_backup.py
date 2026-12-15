"""Prepare and verify encrypted backup bundles locally using age X25519."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import zipfile

from restore_check import protected_path, verify_backup
from security_checkpoint import make_checkpoint, verify_checkpoint, read_private, encode

MAX_DB = 64 * 1024 * 1024
MAX_BUNDLE = MAX_DB + 2 * 1024 * 1024
RECIPIENT = re.compile(r"age1[0-9a-z]{58}")


def private_directory(path):
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077:
        raise ValueError("private directory required")


def age_run(*args):
    binary = shutil.which("age")
    if not binary:
        raise ValueError("age executable unavailable")
    subprocess.run([binary, *map(str,args)], check=True, timeout=120,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


def snapshot(source, target):
    source = protected_path(source)
    target.touch(mode=0o600, exist_ok=False)
    with contextlib.closing(sqlite3.connect(source.as_uri()+"?mode=ro", uri=True, timeout=5)) as src:
        with contextlib.closing(sqlite3.connect(target)) as dst:
            page_count = src.execute("PRAGMA page_count").fetchone()[0]
            page_size = src.execute("PRAGMA page_size").fetchone()[0]
            if page_count * page_size > MAX_DB:
                raise ValueError("ledger too large")
            src.backup(dst,pages=128,sleep=0.1)
    if target.stat().st_size > MAX_DB:
        raise ValueError("snapshot too large")
    verify_backup(target)


def create_bundle(database, destination, recipient, key, sequence):
    if not isinstance(recipient,str) or not RECIPIENT.fullmatch(recipient):
        raise ValueError("native age recipient required")
    destination = Path(destination).absolute()
    private_directory(destination.parent)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("destination exists")
    with tempfile.TemporaryDirectory(prefix=".joker-export-",dir=destination.parent) as work:
        work = Path(work)
        db, archive, encrypted = work/"ledger.sqlite3",work/"bundle.zip",work/"bundle.age"
        snapshot(database,db)
        checkpoint = make_checkpoint(db,key,sequence)
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_STORED) as out:
            out.write(db,"ledger.sqlite3")
            out.writestr("checkpoint.json",encode(checkpoint))
        age_run("-r",recipient,"-o",encrypted,archive)
        if not 0 < encrypted.stat().st_size <= MAX_BUNDLE:
            raise ValueError("invalid encrypted bundle size")
        encrypted.chmod(0o600)
        with encrypted.open("rb") as source:
            os.fsync(source.fileno())
        # Atomic publication without replacing any existing path.
        os.link(encrypted,destination,follow_symlinks=False)
        directory_fd = os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)


def verify_bundle(bundle, identity, key, expected_sequence):
    bundle = protected_path(bundle)
    identity = protected_path(identity)
    if not 0 < bundle.stat().st_size <= MAX_BUNDLE:
        raise ValueError("invalid bundle size")
    with tempfile.TemporaryDirectory(prefix="joker-verify-") as work:
        work = Path(work)
        archive, db = work/"bundle.zip",work/"ledger.sqlite3"
        age_run("-d","-i",identity,"-o",archive,bundle)
        if archive.stat().st_size > MAX_BUNDLE:
            raise ValueError("decrypted archive too large")
        with zipfile.ZipFile(archive) as source:
            entries = source.infolist()
            if len(entries) != 2 or {entry.filename for entry in entries} != {"ledger.sqlite3","checkpoint.json"}:
                raise ValueError("invalid bundle entries")
            for entry in entries:
                limit = MAX_DB if entry.filename == "ledger.sqlite3" else 4096
                if entry.compress_type != zipfile.ZIP_STORED or not 0 < entry.file_size <= limit:
                    raise ValueError("invalid bundle entry")
            db.touch(mode=0o600,exist_ok=False)
            with source.open("ledger.sqlite3") as inp, db.open("wb") as out:
                shutil.copyfileobj(inp,out,1024*1024)
            checkpoint = json.loads(source.read("checkpoint.json"))
        verify_backup(db)
        verify_checkpoint(db,key,checkpoint,expected_sequence)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("create","verify"))
    parser.add_argument("--bundle",type=Path,required=True)
    parser.add_argument("--database",type=Path)
    parser.add_argument("--recipient")
    parser.add_argument("--identity",type=Path)
    parser.add_argument("--key-file",type=Path,required=True)
    parser.add_argument("--sequence",type=int,required=True)
    args = parser.parse_args()
    try:
        key = read_private(args.key_file,32)
        if args.mode == "create":
            if args.database is None or args.recipient is None:
                raise ValueError("database and recipient required")
            create_bundle(args.database,args.bundle,args.recipient,key,args.sequence)
        else:
            if args.identity is None:
                raise ValueError("identity required")
            verify_bundle(args.bundle,args.identity,key,args.sequence)
    except (OSError,ValueError,TypeError,sqlite3.Error,subprocess.SubprocessError,zipfile.BadZipFile):
        print("ENCRYPTED_BACKUP_REJECTED")
        return 1
    print("ENCRYPTED_BACKUP_CREATED" if args.mode == "create" else "ENCRYPTED_BACKUP_VERIFIED (no restore performed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
