import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import history
import reader
import vault
from synthetic import create_source, OWNER, FRIEND, GROUP


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='.local-history-synthetic-', dir=Path.home())
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = create_source(self.root / 'plaintext', rows=210)

    def build(self, owner=OWNER):
        index, report = history.build(self.source, self.root / 'indexes', owner)
        return history.Store(index), report

    def update_report(self):
        path = self.source / 'report.json'; report = json.loads(path.read_text())
        for item in report['databases']:
            item['plaintext_sha256'] = vault.stamp(self.source / item['database'])['sha256']
        path.write_bytes(vault.json_bytes(report))

    def test_contact_mapping_chronology_and_no_raw_usernames_in_index(self):
        store, report = self.build()
        self.assertEqual(report['coverage']['indexed_rows'], 213)
        chats = store.chats(); friend = next(c for c in chats if c['id'] == history.identity(FRIEND))
        self.assertEqual(friend['name'], '小林（合成）')
        result = store.messages({'chat': friend['id'], 'limit': '10'})
        self.assertEqual(len(result['messages']), 10)
        self.assertTrue(result['has_more'])
        self.assertEqual([r['local_id'] for r in result['messages']], list(range(201,211)))
        self.assertEqual(result['messages'][-1]['direction'], 'received')
        self.assertNotIn(OWNER.encode(), store.database.read_bytes())
        self.assertNotIn(FRIEND.encode(), store.database.read_bytes())

    def test_unknown_owner_never_guesses_direction(self):
        store, report = self.build(None)
        self.assertFalse(report['self_configured'])
        self.assertEqual(store.stats({})['directions'], [{'label': 'unknown', 'count': 213}])
        with self.assertRaisesRegex(vault.VaultError, 'not_found'):
            history.build(self.source, self.root / 'indexes', 'not_a_real_fixture_member')

    def test_date_scope_literal_search_and_pagination(self):
        store, _ = self.build(); chat = history.identity(FRIEND)
        # All hours 00:00--23:00 local on this calendar date are included.
        stats = store.stats({'chat': chat, 'since': '2026-01-01', 'until': '2026-01-01'})
        self.assertEqual(stats['total']['messages'], 16)
        first = store.messages({'chat': chat, 'q': '阅读笔记', 'limit': '100'})
        older = store.messages({'chat': chat, 'q': '阅读笔记', 'limit': '100', 'offset': '100'})
        self.assertFalse({r['id'] for r in first['messages']} & {r['id'] for r in older['messages']})
        self.assertEqual(store.messages({'chat':chat,'q':'%_'})['messages'], [])
        for query in [{'q':'a'},{'q':'a'*101},{'since':'2026-02-30'},{'since':'2026-03-01','until':'2026-02-01'},
                      {'limit':'10000'},{'offset':'-1'},{'sql':'DROP TABLE messages'},{'chat':'../other'}]:
            with self.subTest(query=query):
                with self.assertRaises(vault.VaultError): store.messages(query)

    def test_source_hash_sidecars_and_schema_fail_closed(self):
        path = self.source / 'message/message_0.db'
        path.write_bytes(path.read_bytes() + b'tamper')
        with self.assertRaisesRegex(vault.VaultError, 'hash_mismatch'):
            self.build()

    def test_missing_hash_cannot_masquerade_as_verified_version(self):
        report_path = self.source / 'report.json'; report=json.loads(report_path.read_text())
        report['databases'][0].pop('plaintext_sha256'); report_path.write_bytes(vault.json_bytes(report))
        with self.assertRaisesRegex(vault.VaultError, 'hash_missing'):
            self.build()

    def test_plaintext_sidecar_rejected(self):
        (self.source / 'message/message_0.db-wal').write_bytes(b'pending')
        with self.assertRaisesRegex(vault.VaultError, 'sidecar'):
            self.build()

    def test_sender_conflict_stays_unknown(self):
        table = 'Msg_' + hashlib.md5(GROUP.encode()).hexdigest()
        db=sqlite3.connect(self.source / 'message/message_0.db')
        db.execute('UPDATE ' + table + " SET message_content=? WHERE local_id=1", (FRIEND + ':\n合成冲突',)); db.commit(); db.close()
        self.update_report(); store, report = self.build()
        self.assertEqual(report['coverage']['sender_conflicts'], 1)
        row = store.messages({'chat':history.identity(GROUP)})['messages'][0]
        self.assertEqual(row['sender'], '未识别发言人')
        self.assertEqual(row['direction'], 'unknown')

    def test_cross_database_duplicates_and_conflict_preserve_success(self):
        store, _ = self.build()
        original_hash = vault.stamp(store.database)['sha256']
        extra = self.source / 'message/message_1.db'; extra.write_bytes((self.source / 'message/message_0.db').read_bytes()); extra.chmod(0o600)
        report_path=self.source/'report.json'; report=json.loads(report_path.read_text())
        report['databases'].append({'database':'message/message_1.db','plaintext_sha256':vault.stamp(extra)['sha256']})
        report_path.write_bytes(vault.json_bytes(report))
        _, manifest = self.build(); self.assertEqual(manifest['coverage']['duplicate_rows'],213)
        db=sqlite3.connect(extra); table='Msg_'+hashlib.md5(FRIEND.encode()).hexdigest()
        db.execute('UPDATE '+table+' SET message_content=? WHERE local_id=1',('different synthetic body',)); db.commit(); db.close()
        self.update_report()
        before=set((self.root/'indexes').iterdir())
        with self.assertRaisesRegex(vault.VaultError,'duplicate_message_conflict'): self.build()
        self.assertEqual(set((self.root/'indexes').iterdir()),before)
        self.assertEqual(vault.stamp(store.database)['sha256'],original_hash)

    def test_unsupported_schema_cleans_candidate(self):
        db=sqlite3.connect(self.source/'message/message_0.db')
        table='Msg_'+hashlib.md5(FRIEND.encode()).hexdigest()
        db.execute('ALTER TABLE '+table+' RENAME COLUMN create_time TO unsupported_clock'); db.commit(); db.close(); self.update_report()
        with self.assertRaisesRegex(vault.VaultError,'unsupported_message_schema'): self.build()
        self.assertEqual(list((self.root/'indexes').iterdir()),[])

    def test_source_change_during_build_keeps_old_index(self):
        real_sources=history.sources; calls=0
        def changed(path):
            nonlocal calls
            result=real_sources(path); calls+=1
            return ('changed',result[1]) if calls==2 else result
        with patch.object(history,'sources',side_effect=changed):
            with self.assertRaisesRegex(vault.VaultError,'source_changed'): self.build()
        self.assertEqual(list((self.root/'indexes').iterdir()),[])

    def test_exports_are_private_scoped_and_explicitly_partial(self):
        store, _=self.build()
        before=vault.stamp(store.database)['sha256']
        result=store.export({'chat':history.identity(FRIEND),'limit':'10'},self.root/'exports')
        target=Path(result['directory']); self.assertEqual(result['rows'],10); self.assertTrue(result['has_more'])
        for name in ('messages.md','messages.json'): self.assertEqual((target/name).stat().st_mode&0o777,0o600)
        data=json.loads((target/'messages.json').read_text()); self.assertEqual(len(data['messages']),10)
        self.assertEqual(vault.stamp(store.database)['sha256'],before)
        with self.assertRaisesRegex(vault.VaultError,'select_conversation'): store.export({},self.root/'exports')
        with self.assertRaisesRegex(vault.VaultError,'invalid_page'):
            store.export({'chat':history.identity(FRIEND),'limit':'1001'},self.root/'exports')

    def cli(self, *args):
        return subprocess.run([sys.executable, str(vault.REPO/'scripts/history.py'), *args],capture_output=True,text=True)

    def test_cli_conversations_search_filtered_statistics_and_exports(self):
        store,_=self.build()
        listing=self.root/'query/chats.json'
        result=self.cli('chats','--index',str(store.root),'--output',str(listing))
        self.assertEqual(result.returncode,0,result.stdout)
        self.assertEqual(json.loads(result.stdout)['conversations'],2)
        self.assertNotIn('小林',result.stdout+result.stderr)
        self.assertEqual(len(json.loads(listing.read_text())['chats']),2)
        selected=self.root/'query/selected.json'
        result=self.cli('search','--index',str(store.root),'--chat',history.identity(FRIEND),'--q','第 210 条',
                        '--output',str(selected))
        self.assertEqual(result.returncode,0,result.stdout)
        self.assertEqual(json.loads(result.stdout)['messages'],1)
        self.assertNotIn('合成消息',result.stdout+result.stderr)
        self.assertEqual(json.loads(selected.read_text())['messages'][0]['local_id'],210)
        self.assertEqual(selected.stat().st_mode&0o777,0o600)
        result=self.cli('stats','--index',str(store.root),'--chat',history.identity(FRIEND),'--since','2026-01-01','--until','2026-01-01')
        self.assertEqual(result.returncode,0,result.stdout)
        self.assertEqual(json.loads(result.stdout)['total']['messages'],16)
        result=self.cli('export','--index',str(store.root),'--chat',history.identity(FRIEND),'--limit','5','--output',str(self.root/'cli-exports'))
        self.assertEqual(result.returncode,0,result.stdout)
        self.assertEqual(json.loads(result.stdout)['rows'],5)

    def test_cli_search_invalid_range_does_not_publish_or_echo_contents(self):
        store,_=self.build(); output=self.root/'query/invalid.json'
        result=self.cli('search','--index',str(store.root),'--chat',history.identity(FRIEND),'--q','a','--output',str(output))
        self.assertEqual(result.returncode,1)
        self.assertEqual(json.loads(result.stdout)['error'],'search_requires_2_to_100_characters')
        self.assertFalse(output.exists())

    def test_changed_index_rejected_on_query(self):
        store, _=self.build(); store.database.write_bytes(store.database.read_bytes()+b'x')
        with self.assertRaisesRegex(vault.VaultError,'changed'): store.chats()
        with self.assertRaisesRegex(vault.VaultError,'hash_mismatch'): history.Store(store.root)

    def test_compressed_xml_oversize_and_secret_redaction(self):
        try:
            from compression import zstd
            compress=zstd.compress
        except ImportError:
            import zstandard
            compress=zstandard.ZstdCompressor().compress
        text='合成正文：保留完整标点。'
        self.assertEqual(reader.body(1,compress(text.encode()))['text'],text)
        self.assertEqual(reader.body(1,b'',compress(text.encode()))['text'],text)
        self.assertNotEqual(reader.decode(b'\x28\xb5\x2f\xfdBAD')[1],'ok')
        self.assertEqual(reader.body(1,'x'*(reader.LIMIT+1))['state'],'oversize')
        self.assertEqual(reader.body(1,'<!DOCTYPE a [<!ENTITY x "bad">]><a>&x;</a>')['state'],'invalid_xml')
        self.assertEqual(reader.body(49,'<msg><appmsg><title>合成标题</title><des>合成说明</des></appmsg></msg>')['text'],'合成标题\n合成说明')
        self.assertEqual(reader.body(47,'not an image')['state'],'placeholder')
        self.assertNotIn('syntheticpassword123',reader.body(1,'password=syntheticpassword123')['text'])

    def test_zstd_decompression_output_limit_and_fallback(self):
        try:
            from compression import zstd
            compress=zstd.compress
        except ImportError:
            import zstandard
            compress=zstandard.ZstdCompressor().compress
        self.assertEqual(reader.decode(compress(b'x'*(reader.LIMIT+1)))[1],'oversize')
        try:
            import zstandard
        except ImportError:
            return  # Only required on Python < 3.14.
        with patch.dict(sys.modules,{'compression':None}):
            self.assertEqual(reader.decode(zstandard.ZstdCompressor().compress('合成压缩正文'.encode())),('合成压缩正文','ok'))
            self.assertNotEqual(reader.decode(zstandard.ZstdCompressor().compress(b'x'*(reader.LIMIT+1)))[1],'ok')

    def test_encrypted_synthetic_database_to_cli_export(self):
        # Native SQLite creates real reserved-byte pages for an end-to-end fixture.
        # No WeChat process or user database is involved.
        import ctypes
        import ctypes.util
        import hmac
        import struct
        from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
        library=ctypes.util.find_library('sqlite3')
        if not library: self.skipTest('SQLite shared library unavailable')
        lib=ctypes.CDLL(library)
        lib.sqlite3_open.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_void_p)]
        lib.sqlite3_close.argtypes=[ctypes.c_void_p]
        lib.sqlite3_file_control.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_int,ctypes.c_void_p]
        lib.sqlite3_exec.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
        encrypted=self.root/'encrypted'
        raw=b'F'*32; salt=b'S'*16
        key=hashlib.pbkdf2_hmac('sha512',raw,salt,256000,32)
        mac_key=hashlib.pbkdf2_hmac('sha512',key,bytes(x^0x3a for x in salt),2,32)
        original={}
        for name in ('contact/contact.db','session/session.db','message/message_0.db'):
            path=self.source/name
            handle=ctypes.c_void_p(); self.assertEqual(lib.sqlite3_open(str(path).encode(),ctypes.byref(handle)),0)
            try:
                self.assertEqual(lib.sqlite3_exec(handle,b'SELECT * FROM sqlite_master;',None,None,None),0)
                reserve=ctypes.c_int(80)
                self.assertEqual(lib.sqlite3_file_control(handle,b'main',38,ctypes.byref(reserve)),0)
                # page_size is already 4096; setting it here resets the reserved-byte control.
                self.assertEqual(lib.sqlite3_exec(handle,b'VACUUM;',None,None,None),0)
            finally: lib.sqlite3_close(handle)
            plain=path.read_bytes(); self.assertEqual(plain[20],80)
            original[name]=hashlib.sha256(plain).hexdigest()
            output=bytearray()
            for offset in range(0,len(plain),4096):
                page=plain[offset:offset+4096]; first=offset==0; start=16 if first else 0; iv=b'I'*16
                enc=Cipher(algorithms.AES(key),modes.CBC(iv)).encryptor()
                ciphertext=enc.update(page[start:4016])+enc.finalize()
                tag=hmac.new(mac_key,ciphertext+iv+struct.pack('<I',offset//4096+1),hashlib.sha512).digest()
                output+=(salt if first else b'')+ciphertext+iv+tag
            target=encrypted/name; vault.private_dir(target.parent); vault.write_private(target,bytes(output))
        before={n:vault.stamp(encrypted/n)['sha256'] for n in original}
        snap=vault.snapshot(encrypted,self.root/'vault',guard=lambda:True)
        keys=self.root/'secrets/raw.json'; vault.private_dir(keys.parent); vault.write_private(keys,vault.json_bytes({'raw_key':raw.hex()}))
        decrypted,count=vault.decrypt(snap,self.root/'decrypted',keys)
        self.assertEqual(count,3)
        index,_=history.build(decrypted,self.root/'indexes',OWNER)
        store=history.Store(index)
        self.assertEqual(store.stats({})['total']['messages'],213)
        export=store.export({'chat':history.identity(FRIEND),'q':'阅读笔记','limit':'5'},self.root/'exports')
        self.assertEqual(export['rows'],5)
        self.assertIn('合成消息',(Path(export['directory'])/'messages.md').read_text())
        self.assertEqual(before,{n:vault.stamp(encrypted/n)['sha256'] for n in original})


if __name__=='__main__': unittest.main()
