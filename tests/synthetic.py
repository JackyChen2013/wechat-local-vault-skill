"""Fictional fixture generator only; never discovers or reads a WeChat directory."""
import argparse
from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import history
import vault

OWNER = 'sample_owner'
FRIEND = 'sample_friend'
MEMBER = 'sample_member'
GROUP = 'sample_group@chatroom'


def create_source(root, rows=210):
    root = vault.private_dir(root)
    contact = root / 'contact/contact.db'
    vault.private_dir(contact.parent)
    with closing(sqlite3.connect(contact)) as db:
        db.execute('CREATE TABLE contact(username TEXT,nick_name TEXT,remark TEXT,local_type INTEGER)')
        db.executemany('INSERT INTO contact VALUES(?,?,?,?)', [
            (OWNER, '示例本人', '', 1), (FRIEND, '小林（合成）', '', 1),
            (MEMBER, '阿禾（合成）', '', 1), (GROUP, '周末读书群（合成）', '', 2)])
        db.commit()
    session = root / 'session/session.db'; vault.private_dir(session.parent)
    with closing(sqlite3.connect(session)) as db:
        db.execute('CREATE TABLE session(id INTEGER)'); db.commit()
    message = root / 'message/message_0.db'; vault.private_dir(message.parent)
    with closing(sqlite3.connect(message)) as db:
        db.execute('CREATE TABLE Name2Id(user_name TEXT)')
        db.executemany('INSERT INTO Name2Id VALUES(?)', [(u,) for u in (OWNER, FRIEND, MEMBER, GROUP)])
        for user in (FRIEND, GROUP):
            table = 'Msg_' + hashlib.md5(user.encode()).hexdigest()
            db.execute('CREATE TABLE ' + table + '(local_id INTEGER,server_id INTEGER,local_type INTEGER,create_time INTEGER,real_sender_id INTEGER,message_content,compress_content,sort_seq INTEGER)')
            for i in range(rows if user == FRIEND else 3):
                # Fixed fictional timestamps and prose; no real names or project details.
                text = f'第 {i + 1} 条合成消息：周末一起读书，交流阅读笔记。'
                sender = 1 if i % 2 == 0 else 2 if user == FRIEND else 3
                typ = 3 if i == 2 else 1
                db.execute('INSERT INTO ' + table + ' VALUES(?,?,?,?,?,?,?,?)',
                           (i + 1, i + 100, typ, 1767225600 + i * 3600, sender, text, None, i + 1))
        db.commit()
    items = []
    for name in ('contact/contact.db', 'session/session.db', 'message/message_0.db'):
        path = root / name; path.chmod(0o600)
        items.append({'database': name, 'plaintext_sha256': vault.stamp(path)['sha256']})
    vault.write_private(root / 'report.json', vault.json_bytes({'complete': True, 'databases': items}))
    return root


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--output', required=True)
    args = parser.parse_args()
    root = vault.private_dir(args.output)
    source = create_source(root / 'plaintext')
    index, manifest = history.build(source, root / 'indexes', OWNER)
    print(vault.json_bytes({'ok': True, 'index': str(index), 'coverage': manifest['coverage']}).decode(), end='')


if __name__ == '__main__':
    main()
