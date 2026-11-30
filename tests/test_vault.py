"""Synthetic-only regression tests. Never open a real WeChat container."""
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import vault
import capture
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def empty_page():
    page = bytearray(4096)
    page[:16] = b'SQLite format 3\0'
    page[16:24] = bytes.fromhex('1000010150402020')
    for offset, value in [(24, 1), (28, 1), (44, 4), (56, 1), (92, 1), (96, 3040000)]:
        struct.pack_into('>I', page, offset, value)
    page[100] = 13
    struct.pack_into('>H', page, 105, 4016)
    return bytes(page)


RAW = b'R' * 32
SALT = b'S' * 16
K1 = hashlib.pbkdf2_hmac('sha512', RAW, SALT, 256000, 32)


def encrypted_page(plain=None, page_number=1):
    plain = plain or empty_page()
    start = 16 if page_number == 1 else 0
    iv = b'I' * 16
    enc = Cipher(algorithms.AES(K1), modes.CBC(iv)).encryptor()
    ciphertext = enc.update(plain[start:4016]) + enc.finalize()
    mac_key = hashlib.pbkdf2_hmac('sha512', K1, bytes(x ^ 0x3a for x in SALT), 2, 32)
    tag = hmac.new(mac_key, ciphertext + iv + struct.pack('<I', page_number), hashlib.sha512).digest()
    return (SALT if page_number == 1 else b'') + ciphertext + iv + tag


class Fixture(unittest.TestCase):
    def setUp(self):
        # Owner-only single-process temp dir outside checkout; never uses user keys.
        self.temp = tempfile.TemporaryDirectory(prefix='.wechat-vault-synthetic-', dir=Path.home())
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def private(self, name, data):
        target = self.root / name
        vault.private_dir(target.parent)
        vault.write_private(target, data)
        return target

    def source(self, payload=None):
        source = self.root / 'source'
        for name in ['contact/contact.db', 'session/session.db', 'message/message_0.db']:
            self.private('source/' + name, payload if payload is not None else encrypted_page())
        return source

    def snapshot(self, payload=None):
        return vault.snapshot(self.source(payload), self.root / 'vault', guard=lambda: True)

    def keys(self, raw=RAW):
        return self.private('secrets/raw.json', vault.json_bytes({'raw_key': raw.hex()}))


class VaultTests(Fixture):
    def test_pinned_vendor_hashes(self):
        for name in ['wal_snapshot.py', 'sqlcipher_decrypt.py']:
            self.assertIsNotNone(vault.load_vendor(name))

    def test_raw_key_decrypts_all_databases_with_integrity(self):
        snap = self.snapshot()
        output, count = vault.decrypt(snap, self.root / 'plain', self.keys())
        self.assertEqual(count, 3)
        self.assertEqual(vault.inspect_db(output / 'message/message_0.db'), {'tables': []})
        self.assertTrue(json.loads((output / 'report.json').read_text())['complete'])
        self.assertEqual((output / 'contact/contact.db').stat().st_mode & 0o777, 0o600)

    def test_derived_keys_are_explicit_per_database(self):
        snap = self.snapshot()
        keys = self.private('secrets/derived.json', vault.json_bytes({'derived_keys': {
            name: K1.hex() for name in ['contact/contact.db', 'session/session.db', 'message/message_0.db']}}))
        _, count = vault.decrypt(snap, self.root / 'plain', keys, 'derived')
        self.assertEqual(count, 3)

    def test_wrong_key_preserves_old_results(self):
        snap = self.snapshot()
        keep = self.private('plain/previous/keep.txt', b'previous successful result')
        with self.assertRaisesRegex(vault.VaultError, 'authentication'):
            vault.decrypt(snap, self.root / 'plain', self.keys(b'X' * 32))
        self.assertEqual(keep.read_bytes(), b'previous successful result')
        self.assertEqual([p.name for p in keep.parent.parent.iterdir()], ['previous'])

    def test_corrupt_pages_partial_pages_and_repeated_page_number_fail(self):
        good = encrypted_page()
        bad = bytearray(good); bad[200] ^= 1
        for i, payload in enumerate([bytes(bad), good[:-1], good + good, b'']):
            with self.subTest(i=i):
                source = self.root / str(i)
                for name in ['contact/contact.db', 'session/session.db', 'message/message_0.db']:
                    self.private(f'{i}/{name}', payload)
                snap = vault.snapshot(source, self.root / f'vault{i}', guard=lambda: True)
                key = self.private(f'keys{i}/raw.json', vault.json_bytes({'raw_key': RAW.hex()}))
                with self.assertRaises((ValueError, vault.VaultError)):
                    vault.decrypt(snap, self.root / f'plain{i}', key)
                self.assertEqual(list((self.root / f'plain{i}').iterdir()), [])

    def test_existing_output_is_never_overwritten(self):
        snap = self.snapshot(); keys = self.keys()
        first, _ = vault.decrypt(snap, self.root / 'plain', keys)
        before = (first / 'report.json').read_bytes()
        with self.assertRaisesRegex(vault.VaultError, 'exists'):
            vault.decrypt(snap, self.root / 'plain', keys)
        self.assertEqual((first / 'report.json').read_bytes(), before)

    def test_later_database_failure_does_not_publish_partial_batch(self):
        snap = self.snapshot()
        keys = self.private('secrets/mixed.json', vault.json_bytes({'derived_keys': {
            'contact/contact.db': K1.hex(), 'session/session.db': (b'X' * 32).hex(),
            'message/message_0.db': K1.hex()}}))
        with self.assertRaisesRegex(vault.VaultError, 'authentication'):
            vault.decrypt(snap, self.root / 'plain', keys, 'derived')
        self.assertEqual(list((self.root / 'plain').iterdir()), [])

    def test_key_permission_and_symlink_rejected(self):
        key = self.keys(); key.chmod(0o644)
        with self.assertRaises(vault.VaultError): vault.private_file(key)
        key.chmod(0o600)
        link = self.root / 'link'; link.symlink_to(key)
        with self.assertRaises(vault.VaultError): vault.private_file(link)

    def test_data_in_checkout_and_non_private_directories_rejected(self):
        with self.assertRaises(vault.VaultError): vault.private_dir(vault.REPO / '.tmp/private')
        public = self.root / 'public'; public.mkdir(mode=0o755)
        with self.assertRaises(vault.VaultError): vault.private_dir(public)

    def test_running_client_blocked_without_touching_source(self):
        source = self.source()
        with self.assertRaisesRegex(vault.VaultError, 'quit_wechat'):
            vault.snapshot(source, self.root / 'vault', guard=lambda: False)
        self.assertFalse((self.root / 'vault').exists())

    def test_source_change_rejected_and_unpublished_stage_removed(self):
        source = self.source()
        original = vault.shutil.copyfileobj
        changed = False
        def change(incoming, outgoing):
            nonlocal changed
            original(incoming, outgoing)
            if not changed:
                changed = True
                (source / 'contact/contact.db').write_bytes(b'changed')
        with patch.object(vault.shutil, 'copyfileobj', side_effect=change):
            with self.assertRaises(vault.VaultError):
                vault.snapshot(source, self.root / 'vault', guard=lambda: True)
        self.assertEqual(list((self.root / 'vault/snapshots').iterdir()), [])

    def test_full_disk_removes_only_unpublished_stage(self):
        source = self.source()
        with patch.object(vault.shutil, 'copyfileobj', side_effect=OSError(errno.ENOSPC, 'synthetic')):
            with self.assertRaises(OSError): vault.snapshot(source, self.root / 'vault', guard=lambda: True)
        self.assertEqual(list((self.root / 'vault/snapshots').iterdir()), [])
        self.assertEqual((source / 'contact/contact.db').read_bytes(), encrypted_page())

    def test_symlink_and_rollback_journal_rejected(self):
        source = self.source()
        journal = source / 'contact/contact.db-journal'; journal.write_bytes(b'pending')
        with self.assertRaises(vault.VaultError): vault.snapshot(source, self.root / 'vault', guard=lambda: True)
        journal.unlink()
        target = source / 'contact/contact.db'; target.unlink()
        target.symlink_to(self.private('external.db', encrypted_page()))
        with self.assertRaises(vault.VaultError): vault.snapshot(source, self.root / 'vault', guard=lambda: True)

    def test_tampered_manifest_path_and_untracked_wal_rejected(self):
        snap = self.snapshot()
        self.private(str(snap.relative_to(self.root)) + '/contact/contact.db-wal', b'bad')
        with self.assertRaisesRegex(vault.VaultError, 'untracked'):
            vault.validate_snapshot(snap)
        (snap / 'contact/contact.db-wal').unlink()
        manifest_path = snap / 'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        manifest['files']['../outside.db'] = {'sha256': '0' * 64}
        manifest_path.write_bytes(vault.json_bytes(manifest))
        with self.assertRaisesRegex(vault.VaultError, 'path'):
            vault.validate_snapshot(snap)

    def test_modified_snapshot_fails_before_decrypt(self):
        snap = self.snapshot(); (snap / 'contact/contact.db').write_bytes(b'tampered')
        with self.assertRaisesRegex(vault.VaultError, 'integrity'):
            vault.decrypt(snap, self.root / 'plain', self.keys())

    def test_actual_sqlite_wal_committed_rows_only(self):
        path = self.root / 'wal.db'; db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA journal_mode=WAL'); db.execute('PRAGMA wal_autocheckpoint=0')
            db.execute('PRAGMA cache_size=1'); db.execute('PRAGMA cache_spill=5')
            db.execute('CREATE TABLE records(body)'); db.commit()
            db.execute("INSERT INTO records VALUES ('committed')"); db.commit()
            main = path.read_bytes(); wal_path = Path(str(path) + '-wal'); previous = wal_path.read_bytes()
            db.execute('BEGIN'); db.execute('INSERT INTO records VALUES (randomblob(200000))')
            self.assertGreater(len(wal_path.read_bytes()), len(previous))
            module = vault.load_vendor('wal_snapshot.py')
            merged = self.private('merged/result.db', module.read_snapshot(str(path)))
            with vault.open_readonly(merged) as check:
                self.assertEqual(check.execute('SELECT count(*) FROM records').fetchone()[0], 1)
                self.assertEqual(check.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            damaged = bytearray(previous); damaged[-1] ^= 1
            with self.assertRaises(ValueError): module.merge_committed_pages(main, damaged)
        finally:
            db.rollback(); db.close()

    def test_export_is_bounded_private_and_cannot_execute_sql(self):
        path = self.root / 'plain/data.db'; vault.private_dir(path.parent)
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE notes(body TEXT, attachment BLOB)')
            db.executemany('INSERT INTO notes VALUES (?,?)', [('hello', b'abc'), ('world', b'xyz')])
        db.close()
        path.chmod(0o600)
        before = path.read_bytes()
        output = self.root / 'exports/rows.json'
        self.assertEqual(vault.export_rows(path, 'notes', output, 1), 1)
        data = json.loads(output.read_text())
        self.assertEqual(data['rows'][0]['body'], 'hello')
        self.assertEqual(data['rows'][0]['attachment'], {'binary_bytes': 3})
        for table, limit in [('notes; DROP TABLE notes', 1), ('notes', 1001), ('notes', 0)]:
            with self.assertRaises(vault.VaultError): vault.export_rows(path, table, self.root / 'exports/fail.json', limit)
        self.assertEqual(path.read_bytes(), before)
        with self.assertRaises(FileExistsError): vault.export_rows(path, 'notes', output)

    def test_cli_failure_does_not_echo_input_paths(self):
        marker = 'PRIVATE-ACCOUNT-MARKER'
        result = subprocess.run([sys.executable, str(vault.REPO / 'scripts/vault.py'), 'inspect', '--database', str(self.root / marker)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertFalse(json.loads(result.stdout)['ok'])


class CaptureTests(Fixture):
    def fake_app(self):
        import plistlib
        executable = self.private('apps/WeChat.app/Contents/MacOS/WeChat', b'synthetic executable')
        self.private('apps/WeChat.app/Contents/Info.plist', plistlib.dumps({'CFBundleIdentifier': 'com.tencent.xinWeChat', 'CFBundleExecutable': 'WeChat'}))
        app = executable.parents[2]
        self.private('apps/WeChat.receipt.json', vault.json_bytes({'copy_executable_sha256': hashlib.sha256(executable.read_bytes()).hexdigest()}))
        return app

    def fake_device(self, keys, fail_load=False):
        from unittest.mock import Mock
        device = Mock(); session = device.attach.return_value
        script = session.create_script.return_value
        def load():
            if fail_load: raise RuntimeError('synthetic failure')
            callback = script.on.call_args[0][1]
            callback({'type': 'log', 'payload': 'ignored'}, None)
            for key in keys:
                callback({'type': 'send', 'payload': {'type': 'raw-key', 'value': key}}, None)
        script.load.side_effect = load
        return device

    def run_capture(self, device, output='secrets/capture.json'):
        app = self.fake_app()
        with patch.object(capture.sys, 'platform', 'darwin'), patch.object(vault, 'client_stopped', return_value=True):
            return capture.capture(app, self.root / output, 30, device=device, sleep=lambda _: None)

    def test_capture_saves_only_private_key_and_labels_unverified(self):
        device = self.fake_device([RAW.hex()])
        result = self.run_capture(device)
        key = self.root / 'secrets/capture.json'
        self.assertFalse(result['database_verified'])
        self.assertNotIn(RAW.hex(), json.dumps(result))
        self.assertEqual(vault.private_file(key).stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(key.read_text())['raw_key'], RAW.hex())
        device.attach.return_value.detach.assert_called_once()

    def test_empty_or_ambiguous_capture_never_publishes(self):
        for keys in [[], [RAW.hex(), (b'X' * 32).hex()]]:
            with self.subTest(keys_count=len(keys)):
                # Fresh fixture per attempt to preserve exclusive-write contract.
                with tempfile.TemporaryDirectory(dir=self.root) as directory:
                    old = self.root; self.root = Path(directory)
                    try:
                        with self.assertRaises(vault.VaultError): self.run_capture(self.fake_device(keys))
                        self.assertFalse((self.root / 'secrets/capture.json').exists())
                    finally: self.root = old

    def test_failed_hook_resumes_spawned_client_and_detaches(self):
        device = self.fake_device([], fail_load=True)
        with self.assertRaises(RuntimeError): self.run_capture(device)
        device.resume.assert_called_once_with(device.spawn.return_value)
        device.attach.return_value.detach.assert_called_once()
        self.assertFalse((self.root / 'secrets/capture.json').exists())

    def test_running_client_rejected_before_frida_import(self):
        with patch.object(capture.sys, 'platform', 'darwin'), patch.object(vault, 'client_stopped', return_value=False):
            with self.assertRaisesRegex(vault.VaultError, 'quit_wechat'):
                capture.capture(self.root / 'none.app', self.root / 'key.json')

    def test_existing_key_not_overwritten_and_device_not_spawned(self):
        device = self.fake_device([RAW.hex()])
        old = self.private('secrets/capture.json', b'old private key')
        with self.assertRaisesRegex(vault.VaultError, 'already_exists'):
            self.run_capture(device)
        device.spawn.assert_not_called()
        self.assertEqual(old.read_bytes(), b'old private key')

    def test_prepare_signs_only_new_copy_and_preserves_original(self):
        original = self.fake_app()
        before = (original / 'Contents/MacOS/WeChat').read_bytes()
        target = self.root / 'prepared/WeChat.app'
        with patch.object(capture.sys, 'platform', 'darwin'), patch.object(capture, 'run_private') as calls:
            capture.prepare(original, target)
        force_calls = [call.args[0] for call in calls.call_args_list if '--force' in call.args[0]]
        self.assertEqual(len(force_calls), 1)
        self.assertNotEqual(force_calls[0][-1], str(original))
        self.assertEqual((original / 'Contents/MacOS/WeChat').read_bytes(), before)
        self.assertTrue(target.is_dir())
        self.assertTrue(target.with_suffix('.receipt.json').is_file())
        with patch.object(capture.sys, 'platform', 'darwin'):
            with self.assertRaisesRegex(vault.VaultError, 'new_app_copy_required'):
                capture.prepare(original, target)


if __name__ == '__main__':
    unittest.main()
