#!/usr/bin/env python3
"""Explicit source-only distribution; never discovers or packages user data."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FILES = '''.gitignore AGENTS.md LICENSE README.md ROADMAP.md SKILL.md THIRD_PARTY_NOTICES.md requirements.txt requirements-capture.txt
references/capture.md references/data.md references/upgrade-plan.md references/ai-guide.md references/acceptance.md
scripts/vault.py scripts/capture.py scripts/capture_hook.js scripts/reader.py scripts/history.py scripts/package.py
tests/test_vault.py tests/test_history.py tests/test_package.py tests/synthetic.py
vendor/LICENSE.wechat-decrypt vendor/manifest.json vendor/sqlcipher_decrypt.py vendor/wal_snapshot.py
references/analysis-prompts.json'''.split()
PATTERNS = {
    'private_key': r'-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----',
    'credential': r'\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{20,})',
    'account_identifier': r'\bwxid_[A-Za-z0-9_-]{6,}',
    'personal_path': r'(?:/Users/|/home/)[A-Za-z0-9_.-]+/',
    'email': r'\b(?!noreply@users\.noreply\.github\.com)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}',
}


def audit():
    issues = []
    for name in FILES:
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            issues.append({'file': name, 'kind': 'missing_or_symlink'})
            continue
        if path.stat().st_size > 1024 * 1024:
            issues.append({'file': name, 'kind': 'unexpected_large_file'})
            continue
        content = path.read_text()
        for kind, pattern in PATTERNS.items():
            if re.search(pattern, content):
                issues.append({'file': name, 'kind': kind})
    return issues


def history_audit():
    if not (ROOT / '.git').exists():
        return {'available': False, 'anonymous': None}
    value = subprocess.run(['git','log','--all','--format=%an%x00%ae%x00%cn%x00%ce'],cwd=ROOT,capture_output=True,text=True)
    if value.returncode:
        return {'available': False, 'anonymous': None}
    rows = value.stdout.splitlines()
    expected = ['Local Vault Contributors', 'noreply@users.noreply.github.com'] * 2
    return {'available': True, 'anonymous': all(row.split('\0') == expected for row in rows), 'commits': len(rows)}


def build(output):
    issues = audit()
    if issues:
        raise ValueError('source_distribution_audit_failed')
    output = Path(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    manifest = {'version':'0.3.0','source_only':True,'files':{}}
    # Exclusive creation; a previous reviewed artifact is never overwritten.
    with output.open('xb') as target:
        with zipfile.ZipFile(target,'w',compression=zipfile.ZIP_DEFLATED) as archive:
            for name in FILES:
                data=(ROOT/name).read_bytes(); manifest['files'][name]=hashlib.sha256(data).hexdigest()
                info=zipfile.ZipInfo('wechat-local-vault/'+name,(1980,1,1,0,0,0)); info.external_attr=0o100644<<16
                archive.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED)
            info=zipfile.ZipInfo('wechat-local-vault/DISTRIBUTION.json',(1980,1,1,0,0,0)); info.external_attr=0o100644<<16
            archive.writestr(info,json.dumps(manifest,indent=2)+'\n',compress_type=zipfile.ZIP_DEFLATED)
    return {'ok':True,'files':len(FILES),'sha256':hashlib.sha256(output.read_bytes()).hexdigest()}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output'); parser.add_argument('--check-history',action='store_true')
    args=parser.parse_args(); issues=audit()
    result={'ok':not issues,'source_files':len(FILES),'issues':issues}
    if args.check_history:
        result['history']=history_audit()
        if result['history']['anonymous'] is False: result['ok']=False
    if args.output and result['ok']:
        result.update(build(args.output))
    print(json.dumps(result))
    return 0 if result['ok'] else 1


if __name__=='__main__': raise SystemExit(main())
