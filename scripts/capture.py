#!/usr/bin/env python3
"""Optional bounded key capture from an explicitly prepared macOS app copy."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import vault


def run_private(args):
    # Do not propagate subprocess output (which may contain private paths).
    result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        raise vault.VaultError('app_operation_failed')


def app_executable(app):
    app = vault.checked_path(app)
    if app.suffix != '.app' or not app.is_dir():
        raise vault.VaultError('wechat_app_required')
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    if info.get('CFBundleIdentifier') != 'com.tencent.xinWeChat' or info.get('CFBundleExecutable') != 'WeChat':
        raise vault.VaultError('unexpected_app_identity')
    executable = vault.checked_path(app / 'Contents/MacOS/WeChat')
    if not executable.is_file():
        raise vault.VaultError('app_executable_missing')
    return executable


def prepare(original, copy):
    if sys.platform != 'darwin':
        raise vault.VaultError('macos_required')
    original = vault.checked_path(original)
    copy = vault.checked_path(copy)
    private_parent = vault.private_dir(copy.parent)
    if copy.exists() or copy.suffix != '.app' or copy.is_relative_to(original):
        raise vault.VaultError('new_app_copy_required')
    executable = app_executable(original)
    run_private(['codesign', '--verify', '--deep', '--strict', str(original)])
    before = hashlib.sha256(executable.read_bytes()).hexdigest()
    stage = Path(tempfile.mkdtemp(prefix='.appcopy-', dir=private_parent))
    try:
        staged_app = stage / 'WeChat.app'
        shutil.copytree(original, staged_app, symlinks=True)
        run_private(['codesign', '--force', '--deep', '--sign', '-', str(staged_app)])
        run_private(['codesign', '--verify', '--deep', '--strict', str(staged_app)])
        if hashlib.sha256(executable.read_bytes()).hexdigest() != before:
            raise vault.VaultError('original_app_changed')
        run_private(['codesign', '--verify', '--deep', '--strict', str(original)])
        staged_app.rename(copy)
        vault.write_private(copy.with_suffix('.receipt.json'), vault.json_bytes({
            'version': 1, 'copy_executable_sha256': hashlib.sha256(app_executable(copy).read_bytes()).hexdigest(),
            'original_executable_sha256': before,
        }))
    finally:
        shutil.rmtree(stage)


def capture(copy, output, duration=120, device=None, sleep=time.sleep):
    if sys.platform != 'darwin':
        raise vault.VaultError('macos_required')
    if not 30 <= duration <= 300:
        raise vault.VaultError('duration_must_be_30_to_300_seconds')
    if not vault.client_stopped():
        raise vault.VaultError('quit_wechat_before_capture')
    copy = vault.checked_path(copy)
    vault.private_dir(copy.parent)
    receipt = json.loads(vault.private_file(copy.with_suffix('.receipt.json')).read_text())
    executable = app_executable(copy)
    if hashlib.sha256(executable.read_bytes()).hexdigest() != receipt['copy_executable_sha256']:
        raise vault.VaultError('prepared_copy_changed')
    output = vault.checked_path(output)
    vault.private_dir(output.parent)
    if output.exists():
        raise vault.VaultError('key_file_already_exists')
    if device is None:
        import frida
        device = frida.get_local_device()
    # Discard spawned app output; never forward captured console messages.
    pid = device.spawn([str(executable)], stdio='pipe')
    session = None
    resumed = False
    candidates = set()
    failed = threading.Event()
    lock = threading.Lock()

    def receive(message, data):
        if message.get('type') == 'error':
            failed.set()
        if message.get('type') != 'send':
            return
        value = message.get('payload', {})
        if not isinstance(value, dict) or value.get('type') != 'raw-key':
            return
        key = value.get('value')
        try:
            valid = isinstance(key, str) and len(key) == 64 and len(bytes.fromhex(key)) == 32
        except ValueError:
            valid = False
        if valid:
            with lock:
                candidates.add(key.lower())

    try:
        session = device.attach(pid)
        script = session.create_script(Path(__file__).with_name('capture_hook.js').read_text())
        script.on('message', receive)
        script.load()
        device.resume(pid); resumed = True
        # Allow full bounded window: a second raw key must make the result ambiguous.
        sleep(duration)
        script.unload()
        with lock:
            if failed.is_set():
                raise vault.VaultError('hook_failed')
            if len(candidates) != 1:
                raise vault.VaultError('no_key_or_multiple_accounts_seen')
            vault.write_private(output, vault.json_bytes({'version': 1, 'raw_key': next(iter(candidates))}))
        return {'ok': True, 'candidate_saved': True, 'database_verified': False,
                'app_copy_left_running': True}
    finally:
        # Never leave the app suspended; no kill, retry, original signing or relaunch.
        try:
            if not resumed:
                device.resume(pid)
        finally:
            if session is not None:
                session.detach()
            candidates.clear()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    prep = sub.add_parser('prepare-copy')
    prep.add_argument('--original', default='/Applications/WeChat.app')
    prep.add_argument('--copy', required=True)
    cap = sub.add_parser('capture')
    cap.add_argument('--copy', required=True); cap.add_argument('--output', required=True)
    cap.add_argument('--duration', type=int, default=120)
    args = parser.parse_args()
    try:
        if args.action == 'prepare-copy':
            prepare(args.original, args.copy)
            result = {'ok': True, 'copy_prepared': True, 'original_modified': False}
        else:
            result = capture(args.copy, args.output, args.duration)
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': str(exc) if isinstance(exc, vault.VaultError) else type(exc).__name__}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
