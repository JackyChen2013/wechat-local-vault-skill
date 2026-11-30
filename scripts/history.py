#!/usr/bin/env python3
"""Immutable local conversation index, deterministic statistics and private exports."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import tempfile
import time

import reader
import vault

ZONE = timezone(timedelta(hours=8))
VERSION = 'local-history-v1'
DB_NAME = re.compile(r'(?:contact/contact|session/session|message/message_\d+)\.db\Z')
TABLE = re.compile(r'Msg_[a-fA-F0-9]{32}\Z')


def identity(value):
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def sources(root):
    root = vault.private_dir(root)
    report_path = vault.private_file(root / 'report.json')
    report_hash = vault.stamp(report_path)['sha256']
    report = json.loads(report_path.read_text())
    if report.get('complete') is not True:
        raise vault.VaultError('decryption_not_complete')
    found = {}
    for item in report.get('databases', []):
        name = item.get('database', '')
        if not isinstance(name, str) or not DB_NAME.fullmatch(name) or name in found:
            raise vault.VaultError('invalid_database_report')
        expected = item.get('plaintext_sha256')
        if not isinstance(expected, str) or not re.fullmatch('[a-f0-9]{64}', expected):
            raise vault.VaultError('plaintext_hash_missing_redecrypt_with_current_version')
        path = vault.private_file(root / name)
        if any((Path(str(path) + suffix).exists() or Path(str(path) + suffix).is_symlink()) for suffix in ('-wal', '-shm', '-journal')):
            raise vault.VaultError('plaintext_sidecar_rejected')
        if vault.stamp(path)['sha256'] != expected:
            raise vault.VaultError('plaintext_hash_mismatch')
        found[name] = expected
    if not {'contact/contact.db', 'session/session.db'} <= found.keys() or not any(n.startswith('message/') for n in found):
        raise vault.VaultError('required_database_missing')
    return report_hash, found


def columns(db, table):
    return {row[1] for row in db.execute('PRAGMA table_info(' + vault.quote(table) + ')')}


def contacts(root):
    with vault.open_readonly(root / 'contact/contact.db') as db:
        cols = columns(db, 'contact')
        if not {'username', 'nick_name', 'remark'} <= cols:
            raise vault.VaultError('unsupported_contact_schema')
        selected = ['username', 'nick_name', 'remark'] + (['local_type'] if 'local_type' in cols else [])
        result = {}
        for row in db.execute('SELECT ' + ','.join(selected) + ' FROM contact'):
            if not isinstance(row[0], str) or not row[0] or len(row[0]) > 256:
                continue
            username, nickname, remark = row[:3]
            kind = 'group' if username.endswith('@chatroom') else 'enterprise' if username.endswith('@openim') else 'personal'
            result[username] = {'id': identity(username), 'name': reader.redact(str(remark or nickname or '未命名联系人')),
                                'kind': kind}
    return result


def build(source, parent, self_id=None):
    source = vault.private_dir(source)
    parent = vault.private_dir(parent)
    if parent.is_relative_to(source) or source.is_relative_to(parent):
        raise vault.VaultError('index_and_source_must_be_separate')
    before = sources(source)
    people = contacts(source)
    candidates = {u: p for u, p in people.items()}
    mappings = {}
    for name in before[1]:
        if not name.startswith('message/'):
            continue
        with vault.open_readonly(source / name) as db:
            if 'user_name' not in columns(db, 'Name2Id'):
                raise vault.VaultError('unsupported_sender_schema')
            mapping = {r[0]: r[1] for r in db.execute('SELECT rowid,user_name FROM Name2Id')
                       if isinstance(r[1], str) and 0 < len(r[1]) <= 256}
            mappings[name] = mapping
            for username in mapping.values():
                candidates.setdefault(username, {'id': identity(username), 'name': '未命名群聊' if username.endswith('@chatroom') else '未命名联系人',
                                                   'kind': 'group' if username.endswith('@chatroom') else 'personal'})
    if self_id is not None and self_id not in candidates:
        raise vault.VaultError('self_identifier_not_found')
    table_users = {}
    for username in candidates:
        table = 'Msg_' + hashlib.md5(username.encode()).hexdigest()
        if table in table_users:
            raise vault.VaultError('conversation_hash_collision')
        table_users[table] = username
    dataset = identity(json.dumps(before, sort_keys=True))
    stage = Path(tempfile.mkdtemp(prefix='.index-', dir=parent))
    counts = Counter()
    try:
        path = stage / 'history.db'
        vault.write_private(path, b'')
        with closing(sqlite3.connect(path)) as out:
            out.executescript('''
                PRAGMA journal_mode=DELETE;
                CREATE TABLE chats(id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL);
                CREATE TABLE messages(id TEXT PRIMARY KEY,chat_id TEXT NOT NULL,sender_id TEXT,sender TEXT NOT NULL,
                    direction TEXT NOT NULL,ts INTEGER NOT NULL,seq INTEGER NOT NULL,type TEXT NOT NULL,state TEXT NOT NULL,
                    text TEXT NOT NULL,source_db TEXT NOT NULL,source_table TEXT NOT NULL,local_id INTEGER NOT NULL);
                CREATE TABLE dedup(chat_id TEXT,server_id TEXT,semantic TEXT,PRIMARY KEY(chat_id,server_id));
            ''')
            for name, mapping in mappings.items():
                with vault.open_readonly(source / name) as db:
                    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'Msg_*' ORDER BY name")]
                    for table in tables:
                        if not TABLE.fullmatch(table):
                            raise vault.VaultError('unsupported_message_table_name')
                        cols = columns(db, table)
                        required = {'local_id', 'server_id', 'local_type', 'create_time', 'real_sender_id', 'message_content'}
                        if not required <= cols:
                            raise vault.VaultError('unsupported_message_schema')
                        username = table_users.get(table)
                        if username:
                            chat = candidates[username]
                        else:
                            chat = {'id': identity('unmapped:' + table), 'name': '未识别会话', 'kind': 'unknown'}
                        out.execute('INSERT OR IGNORE INTO chats VALUES(?,?,?)', (chat['id'], chat['name'], chat['kind']))
                        fields = sorted(required) + [('compress_content' if 'compress_content' in cols else 'NULL') + ' AS compressed',
                                                    ('sort_seq' if 'sort_seq' in cols else 'local_id') + ' AS sequence']
                        cursor = db.execute('SELECT ' + ','.join(fields) + ' FROM ' + vault.quote(table))
                        keys = [c[0] for c in cursor.description]
                        for values in cursor:
                            row = dict(zip(keys, values)); counts['source_rows'] += 1
                            parsed = reader.body(row['local_type'], row['message_content'], row['compressed'])
                            sender = mapping.get(row['real_sender_id'])
                            prefix = parsed['prefix']
                            sender_conflict = False
                            if chat['kind'] == 'group' and prefix:
                                if sender and sender != prefix:
                                    sender_conflict = True; sender = None
                                elif not sender and prefix in mapping.values():
                                    sender = prefix
                            sender_name = '我' if self_id and sender == self_id else candidates.get(sender, {}).get('name', '未识别发言人')
                            direction = 'sent' if self_id and sender == self_id else 'received' if self_id and sender else 'unknown'
                            ts = row['create_time']
                            invalid_time = not isinstance(ts, int) or not 946684800 <= ts <= int(time.time()) + 86400
                            if invalid_time:
                                ts = 0
                            local_id = row['local_id']
                            if not isinstance(local_id, int):
                                raise vault.VaultError('invalid_local_id')
                            seq = row['sequence'] if isinstance(row['sequence'], int) else local_id
                            raw = hashlib.sha256()
                            for field in ('local_type', 'message_content', 'compressed'):
                                value = row[field]
                                blob = value if isinstance(value, bytes) else str(value).encode()
                                raw.update(len(blob).to_bytes(8, 'big')); raw.update(blob)
                            semantic = identity(str(ts) + '\0' + str(sender) + '\0' + raw.hexdigest())
                            sid = str(row['server_id'] or '')
                            if sid.isdigit() and int(sid) > 0:
                                prior = out.execute('SELECT semantic FROM dedup WHERE chat_id=? AND server_id=?', (chat['id'], sid)).fetchone()
                                if prior:
                                    if prior[0] != semantic:
                                        raise vault.VaultError('duplicate_message_conflict')
                                    counts['duplicate_rows'] += 1; continue
                                out.execute('INSERT INTO dedup VALUES(?,?,?)', (chat['id'], sid, semantic))
                            mid = identity(name + '\0' + table + '\0' + str(local_id))
                            out.execute('INSERT INTO messages VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                                        (mid, chat['id'], identity(sender) if sender else None, sender_name, direction,
                                         ts, seq, parsed['type'], parsed['state'], parsed['text'], name, table, local_id))
                            counts['indexed_rows'] += 1
                            counts['sender_conflicts'] += int(sender_conflict)
                            counts['unknown_senders'] += int(not sender)
                            counts['invalid_timestamps'] += int(invalid_time)
                            counts['parse_' + parsed['state']] += 1
                            if not username:
                                counts['unmapped_conversation_rows'] += 1
            out.executescript('CREATE INDEX by_chat ON messages(chat_id,ts,seq,id); CREATE INDEX by_time ON messages(ts,seq,id); DROP TABLE dedup;')
            out.commit()
            if out.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise vault.VaultError('index_integrity_failed')
        if sources(source) != before:
            raise vault.VaultError('source_changed_during_index')
        manifest = {'version': VERSION, 'dataset': dataset, 'complete': True, 'created_at': int(time.time()),
                    'self_configured': self_id is not None, 'timezone': 'UTC+08:00', 'coverage': dict(counts),
                    'index_sha256': vault.stamp(path)['sha256']}
        vault.write_private(stage / 'manifest.json', vault.json_bytes(manifest))
        target = parent / ('index-' + dataset + '-' + secrets.token_hex(4))
        stage.rename(target)
        return target, manifest
    except BaseException:
        shutil.rmtree(stage)
        raise


def filters(query):
    if set(query) - {'chat', 'q', 'since', 'until', 'offset', 'limit'}:
        raise vault.VaultError('unsupported_filter')
    conditions, args = [], []
    chat = query.get('chat', '')
    if chat:
        if not re.fullmatch('[a-f0-9]{24}', chat):
            raise vault.VaultError('invalid_chat')
        conditions.append('m.chat_id=?'); args.append(chat)
    term = query.get('q', '').strip()
    if term:
        if not 2 <= len(term) <= 100:
            raise vault.VaultError('search_requires_2_to_100_characters')
        conditions.append("m.text LIKE ? ESCAPE '\\'")
        args.append('%' + term.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%')
    dates = {}
    for field in ('since', 'until'):
        if query.get(field):
            try:
                value = query[field]
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value): raise ValueError()
                dates[field] = datetime.strptime(value, '%Y-%m-%d').replace(tzinfo=ZONE)
            except ValueError:
                raise vault.VaultError('invalid_date') from None
    if dates.get('since') and dates.get('until') and dates['since'] > dates['until']:
        raise vault.VaultError('reversed_date_range')
    if 'since' in dates:
        conditions.append('m.ts>=?'); args.append(int(dates['since'].timestamp()))
    if 'until' in dates:
        conditions.append('m.ts<?'); args.append(int((dates['until'] + timedelta(days=1)).timestamp()))
    return (' WHERE ' + ' AND '.join(conditions) if conditions else ''), args


class Store:
    def __init__(self, root):
        self.root = vault.private_dir(root)
        self.manifest = json.loads(vault.private_file(self.root / 'manifest.json').read_text())
        if self.manifest.get('version') != VERSION or self.manifest.get('complete') is not True:
            raise vault.VaultError('invalid_index_manifest')
        self.database = vault.private_file(self.root / 'history.db')
        if vault.stamp(self.database)['sha256'] != self.manifest.get('index_sha256'):
            raise vault.VaultError('index_hash_mismatch')
        self.initial = self.database.stat()

    def connection(self):
        now = self.database.stat()
        if (now.st_size, now.st_mtime_ns, now.st_ino) != (self.initial.st_size, self.initial.st_mtime_ns, self.initial.st_ino):
            raise vault.VaultError('index_changed_restart_required')
        return vault.open_readonly(self.database)

    def query(self, sql, params=()):
        with self.connection() as db:
            db.row_factory = sqlite3.Row
            deadline = time.monotonic() + 3
            db.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
            try:
                return [dict(row) for row in db.execute(sql, params)]
            except sqlite3.OperationalError as exc:
                if 'interrupted' in str(exc):
                    raise vault.VaultError('query_too_broad') from None
                raise

    def chats(self):
        return self.query('SELECT c.id,c.name,c.kind,count(m.id) AS messages,max(m.ts) AS latest FROM chats c JOIN messages m ON m.chat_id=c.id GROUP BY c.id ORDER BY latest DESC,c.id')

    def messages(self, query, maximum=200):
        where, params = filters(query)
        try:
            offset, limit = int(query.get('offset', 0)), int(query.get('limit', 100))
        except (ValueError, TypeError):
            raise vault.VaultError('invalid_page') from None
        if offset < 0 or not 1 <= limit <= maximum:
            raise vault.VaultError('invalid_page')
        rows = self.query('SELECT m.*,c.name AS chat_name FROM messages m JOIN chats c ON c.id=m.chat_id' + where +
                          ' ORDER BY m.ts DESC,m.seq DESC,m.source_db DESC,m.local_id DESC,m.id DESC LIMIT ? OFFSET ?', params + [limit + 1, offset])
        return {'messages': list(reversed(rows[:limit])), 'has_more': len(rows) > limit, 'offset': offset}

    def stats(self, query):
        where, params = filters(query)
        total = self.query('SELECT count(*) AS messages,count(DISTINCT m.chat_id) AS conversations,min(nullif(m.ts,0)) AS first,max(m.ts) AS latest FROM messages m' + where, params)[0]
        group = lambda field: self.query('SELECT ' + field + ' AS label,count(*) AS count FROM messages m' + where + ' GROUP BY label ORDER BY count DESC,label', params)
        return {'total': total, 'types': group('m.type'), 'directions': group('m.direction'),
                'days': self.query("SELECT date(m.ts,'unixepoch','+8 hours') AS label,count(*) AS count FROM messages m" +
                                   (where + ' AND ' if where else ' WHERE ') + 'm.ts>0 GROUP BY label ORDER BY label', params),
                'hours': self.query("SELECT strftime('%H',m.ts,'unixepoch','+8 hours') AS label,count(*) AS count FROM messages m" +
                                    (where + ' AND ' if where else ' WHERE ') + 'm.ts>0 GROUP BY label ORDER BY label', params)}

    def export(self, query, parent):
        query = dict(query)
        query['limit'] = str(int(query.get('limit', 1000)))
        result = self.messages(query, maximum=1000)
        if not query.get('chat'):
            raise vault.VaultError('select_conversation_before_export')
        parent = vault.private_dir(parent)
        stage = Path(tempfile.mkdtemp(prefix='.export-', dir=parent))
        try:
            rows = result['messages']
            notice = '这是本地历史资料。媒体占位未还原，未知作者未归属；历史约定不代表当前待办。'
            lines = ['# 对话记录导出', '', notice, '', '时区：UTC+08:00。', '']
            for row in rows:
                at = datetime.fromtimestamp(row['ts'], ZONE).isoformat() if row['ts'] else '时间未知'
                lines += [f"[{row['id']}] {at} ｜ {row['sender']}", row['text'], '']
            payload = {'version': VERSION, 'dataset': self.manifest['dataset'], 'filters': query,
                       'has_more': result['has_more'], 'coverage': self.manifest['coverage'], 'messages': rows}
            vault.write_private(stage / 'messages.json', vault.json_bytes(payload))
            vault.write_private(stage / 'messages.md', '\n'.join(lines).encode())
            target = parent / ('export-' + secrets.token_hex(8))
            stage.rename(target)
            return {'directory': str(target), 'rows': len(rows), 'has_more': result['has_more']}
        except BaseException:
            shutil.rmtree(stage)
            raise


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    create = sub.add_parser('build')
    create.add_argument('--source', required=True); create.add_argument('--output', required=True)
    create.add_argument('--self-id')
    chats = sub.add_parser('chats'); chats.add_argument('--index', required=True)
    chats.add_argument('--output', required=True)
    search = sub.add_parser('search'); search.add_argument('--index', required=True)
    search.add_argument('--chat', required=True); search.add_argument('--output', required=True)
    search.add_argument('--since', default=''); search.add_argument('--until', default='')
    search.add_argument('--q', default=''); search.add_argument('--offset', default='0'); search.add_argument('--limit', default='100')
    stats = sub.add_parser('stats'); stats.add_argument('--index', required=True)
    stats.add_argument('--chat', default=''); stats.add_argument('--since', default='')
    stats.add_argument('--until', default=''); stats.add_argument('--q', default='')
    export = sub.add_parser('export'); export.add_argument('--index', required=True)
    export.add_argument('--chat', required=True); export.add_argument('--output', required=True)
    export.add_argument('--since', default=''); export.add_argument('--until', default='')
    export.add_argument('--q', default=''); export.add_argument('--offset', default='0'); export.add_argument('--limit', default='1000')
    args = parser.parse_args()
    try:
        if args.action == 'build':
            path, manifest = build(args.source, args.output, args.self_id)
            result = {'ok': True, 'index': path.name, 'coverage': manifest['coverage']}
        elif args.action == 'stats':
            result = {'ok': True, **Store(args.index).stats({k: getattr(args,k) for k in ('chat','since','until','q')})}
        elif args.action == 'chats':
            rows = Store(args.index).chats()
            vault.write_private(Path(args.output).expanduser(), vault.json_bytes({'chats': rows}))
            result = {'ok': True, 'conversations': len(rows)}
        elif args.action == 'search':
            data = Store(args.index).messages({k: getattr(args,k) for k in ('chat','since','until','q','offset','limit')})
            vault.write_private(Path(args.output).expanduser(), vault.json_bytes(data))
            result = {'ok': True, 'messages': len(data['messages']), 'has_more': data['has_more']}
        else:
            result = {'ok': True, **Store(args.index).export({k: getattr(args, k) for k in ('chat','since','until','q','offset','limit')}, args.output)}
        print(json.dumps(result, ensure_ascii=False)); return 0
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': str(exc) if isinstance(exc, vault.VaultError) else type(exc).__name__})); return 1


if __name__ == '__main__':
    raise SystemExit(main())
