#!/usr/bin/env python3
"""Private local snapshots; authenticated decrypt; bounded, read-only exports."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[1]
PAGE = 4096


class VaultError(Exception):
    pass


def checked_path(value):
    path = Path(value).expanduser()
    if not path.is_absolute() or '..' in path.parts:
        raise VaultError('absolute_path_required')
    if any(part.is_symlink() for part in [path, *path.parents]):
        raise VaultError('symlink_rejected')
    return path


def private_dir(value):
    path = checked_path(value)
    if path.is_relative_to(REPO) or REPO.is_relative_to(path):
        raise VaultError('private_data_must_be_outside_checkout')
    # A private directory under a world-writable parent can be renamed/replaced.
    for parent in path.parents:
        if parent.exists() and parent.stat().st_mode & 0o022:
            raise VaultError('writable_ancestor_rejected')
    missing = []
    current = path
    while not current.exists():
        missing.append(current)
        current = current.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise VaultError('directory_must_be_owner_only_0700')
    return path


def private_file(value):
    path = checked_path(value)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise VaultError('file_must_be_owner_only_0600')
    private_dir(path.parent)
    return path


def write_private(path, data):
    path = checked_path(path)
    private_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode()


def load_vendor(name):
    manifest = json.loads((REPO / 'vendor/manifest.json').read_text())
    path = REPO / 'vendor' / name
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != manifest['files'][name]['sha256']:
        raise VaultError('vendor_checksum_mismatch')
    spec = importlib.util.spec_from_file_location('vault_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stamp(path):
    path = checked_path(path)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise VaultError('regular_file_required')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise VaultError('source_changed_during_read')
    return {'size': after.st_size, 'mtime_ns': after.st_mtime_ns, 'sha256': digest.hexdigest()}


def source_files(source):
    # Explicit account path: never select the first or most recently used account.
    source = checked_path(source)
    names = ['contact/contact.db', 'session/session.db']
    names += [str(p.relative_to(source)) for p in sorted((source / 'message').glob('message_*.db'))
              if p.stem.removeprefix('message_').isdigit()]
    if len(names) < 3:
        raise VaultError('contact_session_and_message_databases_required')
    result = {}
    for name in names:
        if (source / (name + '-journal')).exists():
            raise VaultError('rollback_journal_present')
        for suffix in ['', '-wal', '-shm']:
            path = source / (name + suffix)
            if not suffix or path.exists() or path.is_symlink():
                result[name + suffix] = stamp(path)
    return names, result


def client_stopped():
    if sys.platform != 'darwin':
        return False
    import subprocess
    result = subprocess.run(['pgrep', '-x', 'WeChat'], capture_output=True)
    if result.returncode not in (0, 1):
        raise VaultError('client_check_failed')
    return result.returncode == 1


def snapshot(source, vault, guard=client_stopped):
    if not guard():
        raise VaultError('quit_wechat_before_snapshot')
    source = checked_path(source)
    root = private_dir(vault)
    if root.is_relative_to(source) or source.is_relative_to(root):
        raise VaultError('source_and_vault_must_be_separate')
    parent = private_dir(root / 'snapshots')
    names, before = source_files(source)
    stage = Path(tempfile.mkdtemp(prefix='.snapshot-', dir=parent))
    try:
        for name, expected in before.items():
            target = stage / name
            private_dir(target.parent)
            with target.open('xb') as out:
                os.fchmod(out.fileno(), 0o600)
                with (source / name).open('rb') as incoming:
                    shutil.copyfileobj(incoming, out)
                out.flush(); os.fsync(out.fileno())
            if stamp(target)['sha256'] != expected['sha256']:
                raise VaultError('copy_integrity_failed')
        if source_files(source) != (names, before) or not guard():
            raise VaultError('source_changed_during_snapshot')
        write_private(stage / 'manifest.json', json_bytes({'version': 1, 'created_at': int(time.time()),
                      'databases': names, 'files': before}))
        target = parent / ('snapshot-' + time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + stage.name[-8:])
        stage.rename(target)
        return target
    except BaseException:
        shutil.rmtree(stage)  # Only the unpublished directory allocated by this call.
        raise


def validate_snapshot(source):
    source = private_dir(source)
    manifest = json.loads(private_file(source / 'manifest.json').read_text())
    names = manifest.get('databases')
    files = manifest.get('files')
    if manifest.get('version') != 1 or not isinstance(names, list) or not names or len(set(names)) != len(names) or not isinstance(files, dict):
        raise VaultError('invalid_manifest')
    for name, expected in files.items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts or str(relative) != name:
            raise VaultError('invalid_manifest_path')
        path = private_file(source / name)
        if stamp(path)['sha256'] != expected['sha256']:
            raise VaultError('snapshot_integrity_failed')
    for name in names:
        if name not in files or not name.endswith('.db'):
            raise VaultError('invalid_manifest_database')
        for suffix in ['-wal', '-shm', '-journal']:
            path = source / (name + suffix)
            if (path.exists() or path.is_symlink()) and name + suffix not in files:
                raise VaultError('untracked_sidecar')
    return names, files


@contextmanager
def open_readonly(path):
    path = private_file(path)
    db = sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)
    db.execute('PRAGMA query_only=ON')
    db.execute('PRAGMA trusted_schema=OFF')
    db.execute('PRAGMA temp_store=MEMORY')
    try:
        yield db
    finally:
        db.close()


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def inspect_db(path):
    with open_readonly(path) as db:
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise VaultError('sqlite_integrity_failed')
        tables = []
        for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
            cols = [row[1] for row in db.execute('PRAGMA table_info(' + quote(name) + ')')]
            tables.append({'name': name, 'columns': cols, 'rows': db.execute('SELECT count(*) FROM ' + quote(name)).fetchone()[0]})
        return {'tables': tables}


def decrypt(source, output_parent, key_file, key_kind='raw'):
    names, initial_files = validate_snapshot(source)
    source = checked_path(source)
    parent = private_dir(output_parent)
    if parent.is_relative_to(source) or source.is_relative_to(parent):
        raise VaultError('output_and_snapshot_must_be_separate')
    settings = json.loads(private_file(key_file).read_text())
    if key_kind not in ('raw', 'derived'):
        raise VaultError('invalid_key_kind')
    raw = settings.get('raw_key') if key_kind == 'raw' else None
    keys = settings.get('derived_keys', {})
    wal = load_vendor('wal_snapshot.py')
    crypto = load_vendor('sqlcipher_decrypt.py')
    target = parent / source.name
    if target.exists():
        raise VaultError('output_version_exists')
    stage = Path(tempfile.mkdtemp(prefix='.decrypt-', dir=parent))
    try:
        reports = []
        for name in names:
            key = raw if key_kind == 'raw' else keys.get(name)
            if not isinstance(key, str) or len(key) != 64:
                raise VaultError('missing_32_byte_key')
            try:
                if len(bytes.fromhex(key)) != 32:
                    raise ValueError()
            except ValueError:
                raise VaultError('invalid_key_encoding') from None
            try:
                data = wal.read_snapshot(str(source / name))
            except ValueError:
                raise VaultError('wal_validation_failed') from None
            if not data or len(data) % PAGE:
                raise VaultError('invalid_encrypted_page_size')
            # Vendor API writes files: use unique files in our unpublished private stage.
            merged = stage / '.merged'
            write_private(merged, data)
            plain = stage / name
            private_dir(plain.parent)
            write_private(plain, b'')
            try:
                fn = crypto.decrypt_db if key_kind == 'raw' else crypto.decrypt_db_k1
                try:
                    pages = fn(key, str(merged), str(plain), verify=True)
                except ValueError:
                    raise VaultError('database_authentication_failed') from None
            finally:
                merged.unlink()
            reports.append({'database': name, 'pages': pages, 'plaintext_sha256': stamp(plain)['sha256'], **inspect_db(plain)})
        # Recheck the snapshot after reading: fail the whole version if it changed.
        if validate_snapshot(source) != (names, initial_files):
            raise VaultError('snapshot_changed_during_decryption')
        write_private(stage / 'report.json', json_bytes({'complete': True, 'databases': reports}))
        stage.rename(target)
        return target, len(reports)
    except BaseException:
        shutil.rmtree(stage)
        raise


def export_rows(path, table, output, limit=100, offset=0):
    if not 1 <= limit <= 1000 or offset < 0:
        raise VaultError('invalid_export_range')
    with open_readonly(path) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=? AND name NOT LIKE 'sqlite_%'", (table,)).fetchone() is None:
            raise VaultError('table_not_found')
        cursor = db.execute('SELECT * FROM ' + quote(table) + ' LIMIT ? OFFSET ?', (limit, offset))
        columns = [x[0] for x in cursor.description]
        # Binary/compressed payloads are not a decoded transcript.
        rows = [dict(zip(columns, [{'binary_bytes': len(v)} if isinstance(v, bytes) else v for v in row])) for row in cursor]
    write_private(Path(output).expanduser(), json_bytes({'table': table, 'offset': offset, 'rows': rows}))
    return len(rows)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    snap = commands.add_parser('snapshot')
    snap.add_argument('--source', required=True); snap.add_argument('--vault', required=True)
    dec = commands.add_parser('decrypt')
    dec.add_argument('--snapshot', required=True); dec.add_argument('--output', required=True)
    dec.add_argument('--keys', required=True); dec.add_argument('--key-kind', choices=['raw', 'derived'], default='raw')
    inspect = commands.add_parser('inspect'); inspect.add_argument('--database', required=True)
    query = commands.add_parser('export')
    query.add_argument('--database', required=True); query.add_argument('--table', required=True)
    query.add_argument('--output', required=True); query.add_argument('--limit', type=int, default=100)
    query.add_argument('--offset', type=int, default=0)
    args = parser.parse_args()
    try:
        if args.action == 'snapshot':
            result = {'ok': True, 'snapshot': snapshot(args.source, args.vault).name}
        elif args.action == 'decrypt':
            path, count = decrypt(args.snapshot, args.output, args.keys, args.key_kind)
            result = {'ok': True, 'version': path.name, 'database_count': count}
        elif args.action == 'inspect':
            result = {'ok': True, **inspect_db(args.database)}
        else:
            result = {'ok': True, 'rows_exported': export_rows(args.database, args.table, args.output, args.limit, args.offset)}
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as exc:
        # No traceback, raw exception, account path, key or content on stdout/stderr.
        print(json.dumps({'ok': False, 'error': str(exc) if isinstance(exc, VaultError) else type(exc).__name__}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
