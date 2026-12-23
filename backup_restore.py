"""Consistent backup and verified restore for the Host's EHR data.

Uses SQLite's online backup API (safe under WAL mode) and SHA-256 manifest
verification for database/ehr.db, database/encryption.key, and uploads/*.enc.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

from modules import database as db
from modules import security as sec
from modules import storage as storage_mod


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_backup(output_root: Path | None = None) -> Path:
    """Create a timestamped backup directory with SQLite online backup + manifest."""
    root = output_root or (db.ROOT / "backups")
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_dir = root / f"ehr_backup_{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=False)

    manifest_files: dict[str, str] = {}

    if db.DB_PATH.exists():
        dst_db = backup_dir / "ehr.db"
        src_con = db.connect()
        try:
            dst_con = sqlite3.connect(dst_db)
            try:
                src_con.backup(dst_con)
            finally:
                dst_con.close()
        finally:
            src_con.close()
        manifest_files["ehr.db"] = _sha256_file(dst_db)

    if sec.KEY_PATH.exists():
        dst_key = backup_dir / "encryption.key"
        shutil.copy2(sec.KEY_PATH, dst_key)
        manifest_files["encryption.key"] = _sha256_file(dst_key)

    dst_uploads = backup_dir / "uploads"
    dst_uploads.mkdir(parents=True, exist_ok=True)
    if storage_mod.UPLOAD_DIR.exists():
        for entry in sorted(storage_mod.UPLOAD_DIR.iterdir()):
            if entry.is_file():
                target = dst_uploads / entry.name
                shutil.copy2(entry, target)
                manifest_files[f"uploads/{entry.name}"] = _sha256_file(target)

    manifest = {
        "created_at": datetime.now().isoformat(),
        "files": manifest_files,
    }
    (backup_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return backup_dir


def verify_backup(backup_dir: Path) -> tuple[bool, str]:
    """Verify backup manifest and SHA-256 checksums for every backed-up file."""
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, f"Missing manifest.json in {backup_dir}"

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"Corrupted manifest.json: {exc}"

    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        return False, "Backup manifest lists no files."

    if "ehr.db" not in files or "encryption.key" not in files:
        return False, "Backup must contain both ehr.db and encryption.key."

    for rel_path, expected_hash in files.items():
        candidate = (backup_dir / rel_path).resolve()
        try:
            candidate.relative_to(backup_dir.resolve())
        except ValueError:
            return False, f"Invalid path in manifest: {rel_path}"
        if not candidate.is_file():
            return False, f"Missing backed-up file: {rel_path}"
        if _sha256_file(candidate) != expected_hash:
            return False, f"Checksum mismatch for {rel_path}"

    return True, f"Verified {len(files)} file(s)."


def restore_backup(backup_dir: Path, *, safety_backup: bool = True) -> Path | None:
    """Verify checksums and restore database, encryption key, and uploads."""
    ok, msg = verify_backup(backup_dir)
    if not ok:
        raise ValueError(msg)

    safety_dir: Path | None = None
    if safety_backup and (db.DB_PATH.exists() or sec.KEY_PATH.exists()):
        safety_dir = create_backup(db.ROOT / "backups" / "pre_restore")

    db.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    sec.KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    storage_mod.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    # Remove stale SQLite WAL/SHM files before replacing ehr.db
    for suffix in ("-wal", "-shm"):
        Path(str(db.DB_PATH) + suffix).unlink(missing_ok=True)

    shutil.copy2(backup_dir / "ehr.db", db.DB_PATH)
    shutil.copy2(backup_dir / "encryption.key", sec.KEY_PATH)
    try:
        os.chmod(sec.KEY_PATH, 0o600)
    except OSError:
        pass

    # Replace uploads directory contents with backed-up files
    for existing in storage_mod.UPLOAD_DIR.iterdir():
        if existing.is_file():
            existing.unlink()

    src_uploads = backup_dir / "uploads"
    if src_uploads.is_dir():
        for entry in src_uploads.iterdir():
            if entry.is_file():
                shutil.copy2(entry, storage_mod.UPLOAD_DIR / entry.name)

    return safety_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Backup and restore Host EHR database, encryption key, and uploads."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    b_parser = sub.add_parser("backup", help="Create a verified backup snapshot.")
    b_parser.add_argument("--output-dir", type=Path, default=None)

    r_parser = sub.add_parser("restore", help="Verify and restore from a backup folder.")
    r_parser.add_argument("backup_dir", type=Path)
    r_parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm restore without interactive prompt (stop Streamlit server first).",
    )

    args = parser.parse_args(argv)
    if args.command == "backup":
        out = create_backup(args.output_dir)
        print(f"Backup created at: {out}")
        return 0

    if args.command == "restore":
        if not args.yes:
            print("WARNING: Stop the Host Streamlit server (start_host.ps1) before restoring.")
            ans = input(f"Restore live data from {args.backup_dir}? [y/N]: ").strip().lower()
            if ans != "y":
                print("Restore canceled.")
                return 1
        safety = restore_backup(args.backup_dir)
        print(f"Restore completed from: {args.backup_dir}")
        if safety:
            print(f"Pre-restore safety backup saved at: {safety}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
